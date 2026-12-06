#!/usr/bin/env python3
"""`rk-controllers-workloads` release gate (shipped-server definition of done).

Starts the RELEASE `rustkube-server-single` binary the way an operator does
(`server --single-node`, durable storage, production controller defaults,
`--enable-agent-join` so a second Node is a live cluster member) and proves,
with the real pinned `kubectl` v1.37 only, that the five workload
controllers run in it:

1. `discovery-rbac`: the workload kinds and their subresources
   (`daemonsets/status`, `statefulsets/status`, `controllerrevisions`,
   `jobs/status`, `poddisruptionbudgets/status`, `pods/eviction`,
   `nodes/status`, `leases`) are served, and `system:rk-controller-manager`
   holds exactly the grants the controllers write with
   (`kubectl auth can-i --as`).
2. `daemonset`: DESIRED 1 on the server's node, a second node added ->
   DESIRED 2 with a pod scheduled onto it, an image update rolls both pods
   (never more than `maxUnavailable` down) onto a second
   `ControllerRevision`, and deleting the second node takes its pod away
   and DESIRED back to 1.
3. `statefulset-ordered`: `OrderedReady` with `replicas: 2` and a
   `volumeClaimTemplate`: ordinal 0 first, ordinal 1 only once ordinal 0 is
   Ready (0 is held un-Ready for a few seconds to prove the wait), PVCs
   `data-<sts>-0/1`, a `ControllerRevision`, and a RollingUpdate that
   replaces ordinal 1 before ordinal 0.
4. `statefulset-parallel`: `Parallel` creates both pods while neither is
   Ready; an `OrderedReady` control with the same template creates only
   ordinal 0.
5. `job`: the Job controller creates the pod and marks the Job `Complete`
   once the pod succeeded (tracking finalizer released).
6. `pdb`: `minAvailable: 1` over 2 pods -> `currentHealthy 2`,
   `desiredHealthy 1`, `disruptionsAllowed 1`, `expectedPods 2`; one
   eviction succeeds, the next is refused with 429 at the budget.
7. `nodelifecycle`: `Ready=False` -> `not-ready:NoSchedule` +
   `not-ready:NoExecute`; a pod tolerating it for 6s is evicted (with
   `DisruptionTarget`/`DeletionByTaintManager`) after ~6s while an
   unbounded toleration keeps its pod; `Ready=True` lifts the taints.
   Lease-only monitoring: the node stops posting status but keeps renewing
   its Lease for longer than the grace period and stays `Ready=True` and
   untainted; then the Lease renewals stop too and the node turns
   `Ready=Unknown` (`NodeStatusUnknown`) + `unreachable` taints within
   `[grace - 2s, grace + 6.5s]` of its last renewal (38-46.5s for the 40s
   agent-join grace: upstream's 50s default would fail), and its pods are
   marked not Ready.

What the gate plays itself (the sandbox cannot run containers and the
shipped server does not run every controller yet):

* `--fake-runtime`: the server's own kubelet runs pods over the in-memory
  runtime; a Job container never exits, so the gate writes the pod's
  `Succeeded` exit through `pods/status` (as `tools/served-surface` does).
* Extra nodes have no kubelet: a `FakeKubelet` thread acts as theirs over
  `kubectl` (Lease renewal, `Ready` condition, pod `Running`/`Ready`
  status, and the kubelet's final `--grace-period=0` delete of a pod it
  was told to terminate).
* The PV binder is not started by the shipped server (build-graph node
  `rk-controllers-storage`), so `PvBinder` binds each claim the
  StatefulSet controller created to a pre-bound CSI PV the way the binder
  would (`spec.volumeName` + `status.phase: Bound`).

Exit status 0 only when every selected proof completed and passed (`ok` is
never true with zero completed proofs or after an unexpected exception);
`--only` names are validated against the proof list (exit 2 on an unknown
one), and a subset run reports `countsForGate: false`. `--report` writes
JSON.
`--self-test` runs the harness's own unit tests (no server, no kubectl;
also under `PYTHONOPTIMIZE=1`: no `assert` statements are relied upon).
"""

from __future__ import annotations

import argparse
import calendar
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]

NS = "default"
IMAGE_V1 = "registry.invalid/workloads/app:1"
IMAGE_V2 = "registry.invalid/workloads/app:2"
CSI_DRIVER = "local.csi.rustkube.io"
CONTROLLER_MANAGER = "system:rk-controller-manager"
TAINT_NOT_READY = "node.kubernetes.io/not-ready"
TAINT_UNREACHABLE = "node.kubernetes.io/unreachable"


class Failure(Exception):
    pass


def expect(cond: bool, msg: str) -> None:
    if not cond:
        raise Failure(msg)


def wait_for(what: str, probe, timeout: float = 60.0, interval: float = 0.2):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if last:
            return last
        time.sleep(interval)
    raise Failure(f"timed out after {timeout:.0f}s waiting for {what} (last: {last!r})")


def now_rfc3339() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def now_micro() -> str:
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int((t % 1) * 1e6):06d}Z"


def parse_time(ts: str) -> float:
    """RFC 3339 (`Z`, optional fraction) -> unix seconds."""
    base, _, frac = ts.rstrip("Z").partition(".")
    secs = calendar.timegm(time.strptime(base, "%Y-%m-%dT%H:%M:%S"))
    return secs + (float(f"0.{frac}") if frac else 0.0)


# --- pure helpers (unit-tested by --self-test) --------------------------------
def has_taint(node: dict, key: str, effect: str) -> bool:
    return any(t.get("key") == key and t.get("effect") == effect for t in node.get("spec", {}).get("taints") or [])


def taint(node: dict, key: str, effect: str) -> dict | None:
    for t in node.get("spec", {}).get("taints") or []:
        if t.get("key") == key and t.get("effect") == effect:
            return t
    return None


def condition(obj: dict, ctype: str) -> dict | None:
    for c in obj.get("status", {}).get("conditions") or []:
        if c.get("type") == ctype:
            return c
    return None


def is_ready(pod: dict) -> bool:
    c = condition(pod, "Ready")
    return bool(c) and c.get("status") == "True" and not pod["metadata"].get("deletionTimestamp")


def owned_by(obj: dict, kind: str, uid: str) -> bool:
    return any(r.get("kind") == kind and r.get("uid") == uid for r in obj["metadata"].get("ownerReferences") or [])


def table_row(out: str, name: str) -> dict:
    """`kubectl get` table output -> {HEADER: value} of the row named `name`."""
    lines = [line for line in out.splitlines() if line.strip()]
    if not lines:
        raise Failure(f"empty table output looking for {name!r}")
    header = lines[0].split()
    # kubectl pads columns with at least 3 spaces, while multi-word headers
    # ("NODE SELECTOR", "MIN AVAILABLE") hold single spaces: a column starts
    # at a non-space preceded by two spaces (or the line start).
    starts, text = [], lines[0]
    for i, ch in enumerate(text):
        if ch != " " and (i == 0 or text[max(0, i - 2):i] == "  "):
            starts.append(i)
    cols = []
    for idx, s in enumerate(starts):
        e = starts[idx + 1] if idx + 1 < len(starts) else None
        cols.append((text[s:e].strip(), s, e))
    for line in lines[1:]:
        if line.split()[0] == name:
            return {h: line[s:e].strip() if e is not None else line[s:].strip() for h, s, e in cols}
    raise Failure(f"no row {name!r} in table (header {header})")


def parse_watch_stream(text: str) -> list[dict]:
    """Concatenated JSON documents (`kubectl get -w --output-watch-events
    -o json`) -> events; a trailing partial document is ignored."""
    dec, out, i = json.JSONDecoder(), [], 0
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return out
        try:
            obj, i = dec.raw_decode(text, i)
        except json.JSONDecodeError:
            return out
        out.append(obj)


def rolling_update_order(events: list[dict], old_uids: dict[int, str], update_revision: str) -> tuple[list[int], list[str]]:
    """StatefulSet RollingUpdate as seen by a pod watch.

    Returns the ordinals in the order their OLD pod (UID in `old_uids`) was
    first seen terminating or deleted, and the OrderedReady violations: an
    old pod condemned while a HIGHER ordinal was not yet Ready on
    `update_revision` (upstream replaces from the largest ordinal down, one
    at a time, each only after the previous replacement is Ready).
    """
    order: list[int] = []
    violations: list[str] = []
    ready_new: set[int] = set()
    for ev in events:
        pod = ev.get("object") or {}
        md = pod.get("metadata") or {}
        try:
            ordinal = int(md.get("name", "").rsplit("-", 1)[1])
        except (IndexError, ValueError):
            continue
        uid = md.get("uid")
        if uid == old_uids.get(ordinal):
            if (ev.get("type") == "DELETED" or md.get("deletionTimestamp")) and ordinal not in order:
                higher = [o for o in old_uids if o > ordinal and o not in ready_new]
                if higher:
                    violations.append(f"ordinal {ordinal} condemned while {higher} not Ready on the update revision")
                order.append(ordinal)
        elif (md.get("labels") or {}).get("controller-revision-hash") == update_revision and ev.get("type") != "DELETED" and is_ready(pod):
            ready_new.add(ordinal)
    return order, violations


class Watch:
    """`kubectl get <args> --watch-only --output-watch-events -o json` in the
    background; `stop()` returns the events seen."""

    def __init__(self, k: Kubectl, *args: str):
        cmd = [str(k.binary), f"--kubeconfig={k.kubeconfig}", f"--cache-dir={k.cache}", "get", *args, "--watch-only", "--output-watch-events", "-o", "json"]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.chunks: list[str] = []
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self) -> None:
        for line in self.proc.stdout:
            self.chunks.append(line)

    def stop(self) -> list[dict]:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=10)
        self.reader.join(timeout=10)
        return parse_watch_stream("".join(self.chunks))


def eviction_delay_ok(taint_added: float, evicted_at: float, toleration: float, slack: float, ceiling: float) -> bool:
    """A taint-manager eviction of a pod tolerating the taint for
    `toleration` seconds happens no earlier than `toleration - slack` after
    the taint was added (`timeAdded` has second resolution) and no later
    than `toleration + ceiling`."""
    d = evicted_at - taint_added
    return toleration - slack <= d <= toleration + ceiling


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- kubectl ------------------------------------------------------------------
class Kubectl:
    def __init__(self, binary: Path, kubeconfig: Path, cache: Path, log: list | None):
        self.binary, self.kubeconfig, self.cache, self.log = binary, kubeconfig, cache, log
        self.lock = threading.Lock()

    def run(self, *args: str, stdin: str | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
        cmd = [str(self.binary), f"--kubeconfig={self.kubeconfig}", f"--cache-dir={self.cache}", *args]
        r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
        if self.log is not None:
            with self.lock:
                self.log.append({"kubectl": " ".join(args), "exit": r.returncode, "stdout": r.stdout[-1500:], "stderr": r.stderr[-800:]})
        return r

    def ok(self, *args: str, stdin: str | None = None, timeout: int = 60) -> str:
        r = self.run(*args, stdin=stdin, timeout=timeout)
        if r.returncode != 0:
            raise Failure(f"kubectl {' '.join(args)}: exit {r.returncode}: {r.stderr.strip() or r.stdout.strip()}")
        return r.stdout

    def fails(self, *args: str, needle: str, stdin: str | None = None) -> str:
        r = self.run(*args, stdin=stdin)
        out = (r.stderr + r.stdout).strip()
        if r.returncode == 0 or needle not in out:
            raise Failure(f"kubectl {' '.join(args)}: expected a failure containing {needle!r}, got exit {r.returncode}: {out}")
        return out

    def json(self, *args: str) -> dict:
        return json.loads(self.ok(*args, "-o", "json"))

    def maybe(self, *args: str) -> dict | None:
        r = self.run(*args, "-o", "json")
        if r.returncode != 0:
            if "NotFound" in r.stderr or "not found" in r.stderr:
                return None
            raise Failure(f"kubectl {' '.join(args)}: exit {r.returncode}: {r.stderr.strip()}")
        return json.loads(r.stdout)

    def apply(self, obj: dict) -> str:
        return self.ok("apply", "-f", "-", stdin=json.dumps(obj))

    def create(self, obj: dict) -> dict:
        return json.loads(self.ok("create", "-f", "-", "-o", "json", stdin=json.dumps(obj)))

    def raw(self, path: str) -> dict:
        return json.loads(self.ok("get", "--raw", path))

    def pods(self, selector: str) -> list[dict]:
        return self.json("get", "pods", "-n", NS, "-l", selector)["items"]


def merge_status(k: Kubectl, kind: str, name: str, patch: dict, ns: str | None = NS, kind_of_patch: str = "merge") -> subprocess.CompletedProcess:
    args = ["patch", kind, name, "--subresource=status", f"--type={kind_of_patch}", "-p", json.dumps(patch)]
    if ns is not None:
        args += ["-n", ns]
    return k.run(*args)


# --- the parts the sandbox / shipped server does not provide ------------------
class FakeKubelet(threading.Thread):
    """The kubelet of a node the gate adds (there is no process behind it).

    Every `period`: renews `kube-node-lease/<node>` unless `renew_lease` is
    off, posts the `Ready` condition (`ready`, a heartbeat) unless
    `post_node_status` is off — the two are independent, as in a real
    kubelet (status every 5 min or on change, Lease every 10s) — reports its
    pods `Running`/`Ready`, and finishes the deletion of pods it was told to
    terminate (a kubelet's final grace-0 delete) once they have been
    terminating for `finalize_after` seconds.
    """

    def __init__(self, k: Kubectl, node: str, period: float = 1.0, finalize_after: float = 3.0):
        super().__init__(daemon=True, name=f"fake-kubelet-{node}")
        self.k, self.node, self.period, self.finalize_after = k, node, period, finalize_after
        self.ready = "True"
        self.renew_lease = True
        self.post_node_status = True
        # `time.monotonic()` of the last successful Lease renewal.
        self.last_renew: float | None = None
        self.stop_event = threading.Event()
        self.errors: list[str] = []
        self.terminating_since: dict[str, float] = {}

    def register(self) -> None:
        self.k.create(
            {
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": {
                    "name": self.node,
                    "labels": {"kubernetes.io/hostname": self.node, "kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
                },
            }
        )
        self.k.create(
            {
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": self.node, "namespace": "kube-node-lease"},
                "spec": {"holderIdentity": self.node, "leaseDurationSeconds": 40, "renewTime": now_micro()},
            }
        )
        self.post_status()

    def post_status(self) -> None:
        now = now_rfc3339()
        cap = {"cpu": "4", "memory": "8Gi", "pods": "110", "ephemeral-storage": "50Gi"}
        r = merge_status(
            self.k,
            "node",
            self.node,
            {
                "status": {
                    "capacity": cap,
                    "allocatable": cap,
                    "addresses": [{"type": "InternalIP", "address": "10.255.0.2"}, {"type": "Hostname", "address": self.node}],
                    "conditions": [
                        {
                            "type": "Ready",
                            "status": self.ready,
                            "reason": "KubeletReady" if self.ready == "True" else "KubeletNotReady",
                            "message": "fake kubelet of the controllers-workloads gate",
                            "lastHeartbeatTime": now,
                            "lastTransitionTime": now,
                        }
                    ],
                }
            },
            ns=None,
        )
        if r.returncode != 0:
            self.errors.append(f"node status: {r.stderr.strip()}")

    def renew(self) -> None:
        r = self.k.run(
            "patch", "lease", self.node, "-n", "kube-node-lease", "--type=merge", "-p", json.dumps({"spec": {"renewTime": now_micro()}})
        )
        if r.returncode != 0:
            self.errors.append(f"lease: {r.stderr.strip()}")
        else:
            self.last_renew = time.monotonic()

    def sync_pods(self) -> None:
        r = self.k.run("get", "pods", "-A", "--field-selector", f"spec.nodeName={self.node}", "-o", "json")
        if r.returncode != 0:
            self.errors.append(f"list pods: {r.stderr.strip()}")
            return
        for p in json.loads(r.stdout)["items"]:
            md = p["metadata"]
            key = f"{md['namespace']}/{md['name']}"
            if md.get("deletionTimestamp"):
                since = self.terminating_since.setdefault(key, time.monotonic())
                if time.monotonic() - since >= self.finalize_after:
                    self.k.run("delete", "pod", md["name"], "-n", md["namespace"], "--grace-period=0", "--force", "--wait=false")
                continue
            if p.get("status", {}).get("phase") == "Running" and condition(p, "Ready") and condition(p, "Ready")["status"] == "True":
                continue
            now = now_rfc3339()
            statuses = [
                {
                    "name": c["name"],
                    "image": c["image"],
                    "imageID": "",
                    "ready": True,
                    "restartCount": 0,
                    "started": True,
                    "state": {"running": {"startedAt": now}},
                }
                for c in p["spec"]["containers"]
            ]
            conds = [
                {"type": t, "status": "True", "lastTransitionTime": now}
                for t in ("PodReadyToStartContainers", "Initialized", "Ready", "ContainersReady", "PodScheduled")
            ]
            # Strategic merge: `conditions` merge by `type`, so conditions
            # other components own (`DisruptionTarget`) survive, as with a
            # real kubelet's status manager.
            merge_status(
                self.k,
                "pod",
                md["name"],
                {"status": {"phase": "Running", "hostIP": "10.255.0.2", "startTime": now, "conditions": conds, "containerStatuses": statuses}},
                ns=md["namespace"],
                kind_of_patch="strategic",
            )

    def tick(self) -> None:
        """One kubelet period: Lease renewal and Node status are decoupled."""
        if self.renew_lease:
            self.renew()
        if self.post_node_status:
            self.post_status()
        self.sync_pods()

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.tick()
            except (subprocess.TimeoutExpired, json.JSONDecodeError, KeyError) as e:
                self.errors.append(f"{type(e).__name__}: {e}")
            self.stop_event.wait(self.period)

    def stop(self) -> None:
        self.stop_event.set()
        self.join(timeout=30)


class PvBinder(threading.Thread):
    """Stand-in for the PV binder (not started by the shipped server):
    binds every `data-<sts>-<n>` claim to a fresh pre-bound CSI PV, after
    `hold.get(n, 0)` seconds since the claim was first seen."""

    def __init__(self, k: Kubectl, sts: str, hold: dict[int, float]):
        super().__init__(daemon=True, name=f"pv-binder-{sts}")
        self.k, self.sts, self.hold = k, sts, hold
        self.stop_event = threading.Event()
        self.first_seen: dict[str, float] = {}
        self.bound: dict[str, float] = {}
        self.errors: list[str] = []
        self.pvs: list[str] = []

    def bind(self, pvc: dict) -> None:
        md = pvc["metadata"]
        pv = f"gate-pv-{md['uid'][:13]}"
        r = self.k.run(
            "create",
            "-f",
            "-",
            stdin=json.dumps(
                {
                    "apiVersion": "v1",
                    "kind": "PersistentVolume",
                    "metadata": {"name": pv},
                    "spec": {
                        "capacity": {"storage": "1Gi"},
                        "accessModes": ["ReadWriteOnce"],
                        "persistentVolumeReclaimPolicy": "Delete",
                        "csi": {"driver": CSI_DRIVER, "volumeHandle": f"gate-{md['uid']}"},
                        "claimRef": {"kind": "PersistentVolumeClaim", "namespace": NS, "name": md["name"], "uid": md["uid"]},
                    },
                }
            ),
        )
        if r.returncode != 0 and "AlreadyExists" not in r.stderr:
            raise Failure(f"create PV {pv}: {r.stderr.strip()}")
        if pv not in self.pvs:
            self.pvs.append(pv)
        self.k.ok("patch", "pvc", md["name"], "-n", NS, "--type=merge", "-p", json.dumps({"spec": {"volumeName": pv}}))
        merge_status(self.k, "pv", pv, {"status": {"phase": "Bound"}}, ns=None)
        r = merge_status(self.k, "pvc", md["name"], {"status": {"phase": "Bound", "accessModes": ["ReadWriteOnce"], "capacity": {"storage": "1Gi"}}})
        if r.returncode != 0:
            raise Failure(f"bind PVC {md['name']}: {r.stderr.strip()}")
        self.bound[md["name"]] = time.monotonic()

    def run(self) -> None:
        prefix = f"data-{self.sts}-"
        while not self.stop_event.is_set():
            try:
                r = self.k.run("get", "pvc", "-n", NS, "-o", "json")
                for pvc in json.loads(r.stdout)["items"] if r.returncode == 0 else []:
                    name = pvc["metadata"]["name"]
                    if not name.startswith(prefix) or pvc["spec"].get("volumeName"):
                        continue
                    first = self.first_seen.setdefault(name, time.monotonic())
                    ordinal = int(name[len(prefix):])
                    if time.monotonic() - first >= self.hold.get(ordinal, 0.0):
                        self.bind(pvc)
            except (Failure, subprocess.TimeoutExpired, json.JSONDecodeError, KeyError, ValueError) as e:
                self.errors.append(f"{type(e).__name__}: {e}")
            self.stop_event.wait(0.2)

    def stop(self) -> None:
        self.stop_event.set()
        self.join(timeout=30)


# --- manifests ----------------------------------------------------------------
def pod_template(app: str, image: str = IMAGE_V1, **spec) -> dict:
    return {
        "metadata": {"labels": {"app": app}},
        "spec": {"terminationGracePeriodSeconds": 1, "containers": [{"name": "app", "image": image}], **spec},
    }


def statefulset(name: str, policy: str, *, claims: bool, **spec) -> dict:
    body = {
        "replicas": 2,
        "podManagementPolicy": policy,
        "serviceName": name,
        "selector": {"matchLabels": {"app": name}},
        "template": pod_template(name, **spec),
        "updateStrategy": {"type": "RollingUpdate"},
    }
    if claims:
        body["volumeClaimTemplates"] = [
            {"metadata": {"name": "data"}, "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}}
        ]
    return {"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": {"name": name, "namespace": NS}, "spec": body}


# --- proofs -------------------------------------------------------------------
class Ctx:
    def __init__(self, k: Kubectl, kubectl: Path, kubeconfig: Path, work: Path, local_node: str):
        self.k, self.kubectl, self.kubeconfig, self.work, self.local_node = k, kubectl, kubeconfig, work, local_node
        self.kubelets: list[FakeKubelet] = []

    def fake_kubelet(self, node: str) -> FakeKubelet:
        kk = Kubectl(self.kubectl, self.kubeconfig, self.work / f"kubectl-cache-{node}", None)
        fk = FakeKubelet(kk, node)
        fk.register()
        fk.start()
        self.kubelets.append(fk)
        return fk

    def stop_kubelets(self) -> None:
        for fk in self.kubelets:
            fk.stop()
        self.kubelets.clear()


def prove_discovery_rbac(c: Ctx) -> dict:
    k = c.k
    names = set(k.ok("api-resources", "-o", "name", "--no-headers").split())
    for want in (
        "daemonsets.apps",
        "statefulsets.apps",
        "controllerrevisions.apps",
        "jobs.batch",
        "poddisruptionbudgets.policy",
        "leases.coordination.k8s.io",
        "nodes",
        "pods",
        "persistentvolumeclaims",
    ):
        expect(want in names, f"kubectl api-resources does not list {want}")
    subs = {}
    for path in ("/api/v1", "/apis/apps/v1", "/apis/batch/v1", "/apis/policy/v1"):
        subs.update({r["name"]: r for r in k.raw(path)["resources"]})
    for sub in (
        "daemonsets/status",
        "statefulsets/status",
        "statefulsets/scale",
        "jobs/status",
        "poddisruptionbudgets/status",
        "pods/eviction",
        "pods/status",
        "nodes/status",
    ):
        expect(sub in subs, f"discovery does not serve {sub}")
    expect(subs["pods/eviction"].get("group") == "policy" and subs["pods/eviction"].get("kind") == "Eviction", f"pods/eviction: {subs['pods/eviction']}")
    grants = [
        ("create", "controllerrevisions.apps"),
        ("update", "daemonsets.apps", "--subresource=status"),
        ("update", "statefulsets.apps", "--subresource=status"),
        ("update", "jobs.batch", "--subresource=status"),
        ("update", "poddisruptionbudgets.policy", "--subresource=status"),
        ("create", "persistentvolumeclaims"),
        ("create", "pods"),
        ("delete", "pods"),
        ("patch", "pods", "--subresource=status"),
        ("update", "nodes", "--subresource=status"),
        ("update", "nodes"),
        ("get", "leases.coordination.k8s.io", "-n", "kube-node-lease"),
        ("watch", "leases.coordination.k8s.io", "-n", "kube-node-lease"),
        ("create", "events"),
    ]
    for g in grants:
        out = k.run("auth", "can-i", *g, f"--as={CONTROLLER_MANAGER}", "--as-group=system:authenticated")
        expect(out.stdout.strip() == "yes", f"{CONTROLLER_MANAGER} cannot {' '.join(g)}: {out.stdout.strip()} {out.stderr.strip()}")
    for g in (("create", "jobs.batch"), ("create", "daemonsets.apps"), ("escalate", "clusterroles.rbac.authorization.k8s.io")):
        out = k.run("auth", "can-i", *g, f"--as={CONTROLLER_MANAGER}", "--as-group=system:authenticated")
        expect(out.stdout.strip() == "no", f"{CONTROLLER_MANAGER} unexpectedly can {' '.join(g)}")
    return {"subresources": sorted(s for s in subs if "/" in s), "grantsChecked": len(grants) + 3}


def ds_status(k: Kubectl, name: str) -> dict:
    return k.json("get", "ds", name, "-n", NS).get("status", {})


def revisions_of(k: Kubectl, kind: str, uid: str) -> list[dict]:
    crs = k.json("get", "controllerrevisions", "-n", NS)["items"]
    return sorted((c for c in crs if owned_by(c, kind, uid)), key=lambda c: c.get("revision", 0))


def prove_daemonset(c: Ctx) -> dict:
    k, name, node2 = c.k, "gate-ds", "gate-node-ds"
    ds = c.k.create(
        {
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": name, "namespace": NS},
            "spec": {
                "selector": {"matchLabels": {"app": name}},
                "template": pod_template(name),
                "updateStrategy": {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 1}},
            },
        }
    )
    uid = ds["metadata"]["uid"]

    def columns(want: dict):
        row = table_row(k.ok("get", "ds", name, "-n", NS), name)
        return row if all(row.get(h) == v for h, v in want.items()) else None

    wait_for("DaemonSet DESIRED=1 READY=1", lambda: columns({"DESIRED": "1", "CURRENT": "1", "READY": "1", "UP-TO-DATE": "1", "AVAILABLE": "1"}))
    pods = k.pods(f"app={name}")
    expect(len(pods) == 1 and pods[0]["spec"].get("nodeName") == c.local_node, f"first daemon pod: {[p['spec'].get('nodeName') for p in pods]}")
    revs = revisions_of(k, "DaemonSet", uid)
    expect(len(revs) == 1, f"ControllerRevisions after create: {len(revs)}")
    h1 = revs[0]["metadata"]["labels"].get("controller-revision-hash")
    expect(bool(h1) and pods[0]["metadata"]["labels"].get("controller-revision-hash") == h1, "daemon pod carries the revision hash")

    fk = c.fake_kubelet(node2)
    wait_for("DaemonSet DESIRED=2 READY=2", lambda: columns({"DESIRED": "2", "CURRENT": "2", "READY": "2"}), timeout=60)
    on2 = [p for p in k.pods(f"app={name}") if p["spec"].get("nodeName") == node2]
    expect(len(on2) == 1, f"daemon pod on {node2}: {len(on2)}")

    k.ok("set", "image", f"ds/{name}", f"app={IMAGE_V2}", "-n", NS)
    worst = 0
    deadline = time.monotonic() + 120
    while True:
        st = ds_status(k, name)
        worst = max(worst, int(st.get("numberUnavailable") or 0))
        if (
            st.get("observedGeneration") == 2
            and st.get("updatedNumberScheduled") == 2
            and st.get("numberAvailable") == 2
            and st.get("desiredNumberScheduled") == 2
            and not st.get("numberUnavailable")
        ):
            break
        expect(time.monotonic() < deadline, f"DaemonSet rolling update did not finish: {st}")
        time.sleep(0.2)
    k.ok("rollout", "status", f"ds/{name}", "-n", NS, "--timeout=60s")
    expect(worst <= 1, f"rolling update took {worst} pods down (maxUnavailable 1)")
    revs = revisions_of(k, "DaemonSet", uid)
    expect(len(revs) == 2 and revs[-1].get("revision") == 2, f"ControllerRevisions after update: {[r.get('revision') for r in revs]}")
    h2 = revs[-1]["metadata"]["labels"].get("controller-revision-hash")
    live = [p for p in k.pods(f"app={name}") if not p["metadata"].get("deletionTimestamp")]
    expect(
        len(live) == 2
        and all(p["metadata"]["labels"].get("controller-revision-hash") == h2 and p["spec"]["containers"][0]["image"] == IMAGE_V2 for p in live),
        f"pods after rollout: {[(p['spec'].get('nodeName'), p['spec']['containers'][0]['image']) for p in live]}",
    )
    history = k.ok("rollout", "history", f"ds/{name}", "-n", NS)
    expect(all(f"\n{n} " in "\n" + history for n in ("1", "2")), f"rollout history: {history!r}")

    # The node goes away with its kubelet: nothing but the DaemonSet
    # controller removes its pod (it stays Terminating, as with any dead
    # kubelet, until the gate cleans it up below).
    fk.stop()
    k.ok("delete", "node", node2, "--wait=true", "--timeout=60s")
    wait_for("DaemonSet DESIRED=1 after node removal", lambda: columns({"DESIRED": "1", "CURRENT": "1"}), timeout=60)
    wait_for(
        f"the DaemonSet controller to delete the pod of the removed node {node2}",
        lambda: all(p["metadata"].get("deletionTimestamp") for p in k.pods(f"app={name}") if p["spec"].get("nodeName") == node2),
        timeout=60,
    )
    for p in k.pods(f"app={name}"):
        if p["spec"].get("nodeName") == node2:
            k.ok("delete", "pod", p["metadata"]["name"], "-n", NS, "--grace-period=0", "--force", "--wait=false")
    k.run("delete", "lease", node2, "-n", "kube-node-lease", "--wait=false")
    k.ok("delete", "ds", name, "-n", NS, "--wait=true", "--timeout=60s")
    return {"revisionHashes": [h1, h2], "maxUnavailableObserved": worst, "nodes": [c.local_node, node2]}


def pod_snapshot(k: Kubectl, app: str) -> dict[str, dict]:
    return {p["metadata"]["name"]: p for p in k.pods(f"app={app}")}


def prove_statefulset_ordered(c: Ctx) -> dict:
    k, name = c.k, "gate-web"
    binder = PvBinder(k, name, hold={0: 5.0})
    binder.start()
    try:
        sts = c.k.create(statefulset(name, "OrderedReady", claims=True))
        uid = sts["metadata"]["uid"]
        p0, p1 = f"{name}-0", f"{name}-1"
        held_until = time.monotonic() + 4.0
        seen_0 = False
        while time.monotonic() < held_until:
            pods = pod_snapshot(k, name)
            seen_0 = seen_0 or p0 in pods
            expect(p1 not in pods, f"{p1} created while {p0} was not Ready (OrderedReady)")
            if p0 in pods:
                expect(not is_ready(pods[p0]), f"{p0} Ready before its claim was bound")
            time.sleep(0.2)
        expect(seen_0, f"{p0} not created first")

        def p1_created():
            pods = pod_snapshot(k, name)
            if p1 not in pods:
                return None
            expect(p0 in pods and is_ready(pods[p0]), f"{p1} created but {p0} is not Ready")
            return pods

        pods = wait_for(f"{p1} after {p0} Ready", p1_created, timeout=60)
        ready0 = parse_time(condition(pods[p0], "Ready")["lastTransitionTime"])
        created1 = parse_time(pods[p1]["metadata"]["creationTimestamp"])
        expect(created1 >= ready0, f"{p1} created at {created1} before {p0} Ready at {ready0}")
        wait_for("both ordinals Ready", lambda: all(is_ready(p) for p in pod_snapshot(k, name).values()) and len(pod_snapshot(k, name)) == 2, timeout=60)
        for o in (0, 1):
            pvc = k.json("get", "pvc", f"data-{name}-{o}", "-n", NS)
            expect(pvc["status"].get("phase") == "Bound", f"PVC data-{name}-{o}: {pvc['status']}")
        pod_claims = {
            p["metadata"]["name"]: [v["persistentVolumeClaim"]["claimName"] for v in p["spec"].get("volumes", []) if "persistentVolumeClaim" in v]
            for p in pod_snapshot(k, name).values()
        }
        expect(pod_claims == {p0: [f"data-{p0}"], p1: [f"data-{p1}"]}, f"pod claims: {pod_claims}")
        revs = revisions_of(k, "StatefulSet", uid)
        expect(len(revs) == 1, f"StatefulSet ControllerRevisions: {len(revs)}")
        st = wait_for(
            "StatefulSet status 2/2",
            lambda: (lambda s: s if s.get("readyReplicas") == 2 and s.get("currentRevision") == s.get("updateRevision") else None)(
                k.json("get", "sts", name, "-n", NS).get("status", {})
            ),
        )
        expect(st["currentRevision"] == revs[0]["metadata"]["name"], f"currentRevision {st['currentRevision']} vs {revs[0]['metadata']['name']}")

        # RollingUpdate: highest ordinal first, each only once the previous
        # replacement is Ready -- observed through a pod watch started
        # BEFORE the update (the fake runtime makes pods Ready in well under a
        # second, faster than any polling).
        old_uids = {int(n.rsplit("-", 1)[1]): p["metadata"]["uid"] for n, p in pod_snapshot(k, name).items()}
        watch = Watch(k, "pods", "-n", NS, "-l", f"app={name}")
        time.sleep(1.0)
        k.ok("set", "image", f"sts/{name}", f"app={IMAGE_V2}", "-n", NS)

        def rolled():
            s = k.json("get", "sts", name, "-n", NS).get("status", {})
            done = s.get("updatedReplicas") == 2 and s.get("readyReplicas") == 2 and s.get("currentRevision") == s.get("updateRevision") != st["currentRevision"]
            return s if done else None

        try:
            final = wait_for("the StatefulSet rolling update", rolled, timeout=120)
            time.sleep(0.5)
        finally:
            events = watch.stop()
        update_rev = final["updateRevision"]
        order, violations = rolling_update_order(events, old_uids, update_rev)
        expect(order == [1, 0], f"rolling update replaced ordinals in order {order}, want [1, 0] ({len(events)} watch events)")
        expect(not violations, "; ".join(violations))
        k.ok("rollout", "status", f"sts/{name}", "-n", NS, "--timeout=60s")
        expect(len(revisions_of(k, "StatefulSet", uid)) == 2, "StatefulSet ControllerRevisions after update")
        k.ok("delete", "sts", name, "-n", NS, "--wait=true", "--timeout=60s")
        wait_for("StatefulSet pods gone", lambda: not k.pods(f"app={name}"), timeout=60)
        k.ok("delete", "pvc", f"data-{p0}", f"data-{p1}", "-n", NS, "--wait=false")
        return {"pvcs": [f"data-{p0}", f"data-{p1}"], "updateOrder": order, "revisions": 2}
    finally:
        binder.stop()
        for pv in binder.pvs:
            k.run("delete", "pv", pv, "--wait=false")
        if binder.errors:
            raise Failure(f"PV binder stand-in: {binder.errors[:3]}")


def prove_statefulset_parallel(c: Ctx) -> dict:
    k = c.k
    # Unschedulable on purpose: no pod of either set ever becomes Ready.
    never = {"nodeSelector": {"rustkube.io/controllers-workloads-gate": "nowhere"}}
    k.create(statefulset("gate-par", "Parallel", claims=False, **never))
    k.create(statefulset("gate-ord", "OrderedReady", claims=False, **never))
    pods = wait_for("both Parallel pods", lambda: (lambda p: p if {"gate-par-0", "gate-par-1"} <= set(p) else None)(pod_snapshot(k, "gate-par")), timeout=30)
    expect(not any(is_ready(p) for p in pods.values()), "a Parallel pod is Ready (it must be unschedulable)")
    time.sleep(4)
    ordered = pod_snapshot(k, "gate-ord")
    expect(set(ordered) == {"gate-ord-0"}, f"OrderedReady control created {sorted(ordered)} (want only gate-ord-0)")
    st = k.json("get", "sts", "gate-par", "-n", NS).get("status", {})
    expect(st.get("replicas") == 2 and not st.get("readyReplicas"), f"Parallel status: {st}")
    k.ok("delete", "sts", "gate-par", "gate-ord", "-n", NS, "--wait=true", "--timeout=60s")
    return {"parallelPods": sorted(pods), "orderedControlPods": sorted(ordered)}


def prove_job(c: Ctx) -> dict:
    k, name = c.k, "gate-job"
    job = k.create(
        {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": name, "namespace": NS},
            "spec": {"backoffLimit": 2, "template": {"spec": {"restartPolicy": "Never", "containers": [{"name": "work", "image": IMAGE_V1}]}}},
        }
    )
    uid = job["metadata"]["uid"]
    pod = wait_for("the Job's pod", lambda: (k.pods(f"batch.kubernetes.io/job-name={name}") or [None])[0])
    expect(owned_by(pod, "Job", uid), "Job pod owner")
    expect("batch.kubernetes.io/job-tracking" in (pod["metadata"].get("finalizers") or []), f"pod finalizers: {pod['metadata'].get('finalizers')}")
    pname = pod["metadata"]["name"]
    wait_for("the Job pod Running", lambda: k.json("get", "pod", pname, "-n", NS)["status"].get("phase") == "Running")
    wait_for("Job active=1", lambda: k.json("get", "job", name, "-n", NS).get("status", {}).get("active") == 1)
    now = now_rfc3339()
    done = {
        "status": {
            "phase": "Succeeded",
            "containerStatuses": [
                {
                    "name": "work",
                    "image": IMAGE_V1,
                    "imageID": "",
                    "ready": False,
                    "restartCount": 0,
                    "started": False,
                    "state": {"terminated": {"exitCode": 0, "reason": "Completed", "startedAt": now, "finishedAt": now}},
                }
            ],
        }
    }

    def complete():
        j = k.json("get", "job", name, "-n", NS)
        if (condition(j, "Complete") or {}).get("status") == "True":
            return j
        # The fake runtime never exits a container: play its part (re-asserted
        # because the kubelet may republish its own view).
        merge_status(k, "pod", pname, done)
        return None

    j = wait_for("the Job Complete", complete, timeout=90, interval=0.5)
    expect(j["status"].get("succeeded") == 1 and "completionTime" in j["status"], f"job status: {j['status']}")
    k.ok("wait", "--for=condition=complete", f"job/{name}", "-n", NS, "--timeout=30s")
    row = table_row(k.ok("get", "job", name, "-n", NS), name)
    expect(row.get("STATUS") == "Complete" and row.get("COMPLETIONS") == "1/1", f"kubectl get job: {row}")
    wait_for(
        "the Job's tracking finalizer released",
        lambda: "batch.kubernetes.io/job-tracking" not in (k.json("get", "pod", pname, "-n", NS)["metadata"].get("finalizers") or []),
    )
    k.ok("delete", "job", name, "-n", NS, "--cascade=foreground", "--wait=true", "--timeout=60s")
    return {"pod": pname, "completion": "pod exit written through pods/status by the gate (--fake-runtime)"}


def prove_pdb(c: Ctx) -> dict:
    k = c.k
    for n in ("gate-pdb-a", "gate-pdb-b"):
        k.create({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": n, "namespace": NS, "labels": {"app": "gate-pdb"}}, "spec": pod_template("gate-pdb")["spec"]})
    wait_for("both PDB pods Ready", lambda: len([p for p in k.pods("app=gate-pdb") if is_ready(p)]) == 2, timeout=60)
    k.create(
        {
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": {"name": "gate-pdb", "namespace": NS},
            "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "gate-pdb"}}},
        }
    )

    def status(want: dict):
        p = k.json("get", "pdb", "gate-pdb", "-n", NS)
        st = p.get("status", {})
        if st.get("observedGeneration") != p["metadata"].get("generation"):
            return None
        return st if all(st.get(f) == v for f, v in want.items()) else None

    st = wait_for(
        "PDB status 2 healthy / 1 allowed",
        lambda: status({"currentHealthy": 2, "desiredHealthy": 1, "disruptionsAllowed": 1, "expectedPods": 2}),
    )
    expect((condition({"status": st}, "DisruptionAllowed") or {}).get("status") == "True", f"PDB conditions: {st.get('conditions')}")
    row = table_row(k.ok("get", "pdb", "gate-pdb", "-n", NS), "gate-pdb")
    expect(row.get("MIN AVAILABLE") == "1" and row.get("ALLOWED DISRUPTIONS") == "1", f"kubectl get pdb: {row}")

    def evict(pod: str) -> subprocess.CompletedProcess:
        body = {"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": pod, "namespace": NS}}
        return k.run("create", "--raw", f"/api/v1/namespaces/{NS}/pods/{pod}/eviction", "-f", "-", stdin=json.dumps(body))

    r = evict("gate-pdb-a")
    expect(r.returncode == 0, f"first eviction refused: {r.stderr.strip()}")
    r = evict("gate-pdb-b")
    out = r.stderr + r.stdout
    expect(r.returncode != 0 and ("429" in out or "TooManyRequests" in out or "disruption budget" in out), f"second eviction at the budget: exit {r.returncode}: {out.strip()}")
    expect("disruption budget" in out, f"refusal names the budget: {out.strip()}")
    b = k.json("get", "pod", "gate-pdb-b", "-n", NS)
    expect(not b["metadata"].get("deletionTimestamp"), "gate-pdb-b deleted despite the budget")
    wait_for("evicted pod gone", lambda: k.maybe("get", "pod", "gate-pdb-a", "-n", NS) is None, timeout=60)
    st2 = wait_for("PDB status 1 healthy / 0 allowed", lambda: status({"currentHealthy": 1, "desiredHealthy": 1, "disruptionsAllowed": 0, "expectedPods": 1}))
    k.ok("delete", "pdb", "gate-pdb", "-n", NS)
    k.ok("delete", "pod", "gate-pdb-b", "-n", NS, "--wait=true", "--timeout=60s")
    return {"atBudget": {f: st[f] for f in ("currentHealthy", "desiredHealthy", "disruptionsAllowed", "expectedPods")}, "afterEviction": {f: st2[f] for f in ("currentHealthy", "disruptionsAllowed")}, "refusal": out.strip()[-200:]}


# The node must turn `Unknown` within `[grace - EARLY, grace + LATE]` of its
# last Lease renewal: 38-46.5s for the 40s agent-join grace, so a server that
# fell back to upstream's 50s default (or ignored the Lease) fails.
LEASE_EXPIRY_EARLY = 2.0
LEASE_EXPIRY_LATE = 6.5
# Lease-only phase: longer than the grace period by a clear margin.
LEASE_ONLY_MARGIN = 6.0


def lease_expiry_ok(elapsed: float, grace: float) -> bool:
    return grace - LEASE_EXPIRY_EARLY <= elapsed <= grace + LEASE_EXPIRY_LATE


def lease_only_healthy(node: dict) -> bool:
    """`Ready=True` and no not-ready / unreachable taint of either effect."""
    if (condition(node, "Ready") or {}).get("status") != "True":
        return False
    return not any(has_taint(node, key, eff) for key in (TAINT_NOT_READY, TAINT_UNREACHABLE) for eff in ("NoSchedule", "NoExecute"))


def unreachable_marked(node: dict) -> bool:
    return (
        (condition(node, "Ready") or {}).get("status") == "Unknown"
        and has_taint(node, TAINT_UNREACHABLE, "NoSchedule")
        and has_taint(node, TAINT_UNREACHABLE, "NoExecute")
    )


def prove_nodelifecycle(c: Ctx, grace: float) -> dict:
    k, node = c.k, "gate-node-nl"
    fk = c.fake_kubelet(node)
    wait_for(f"{node} Ready without condition taints", lambda: (lambda n: not (n["spec"].get("taints") or []) and (condition(n, "Ready") or {}).get("status") == "True")(k.json("get", "node", node)), timeout=30)

    def pinned(name: str, seconds: int | None) -> dict:
        tol = {"key": TAINT_NOT_READY, "operator": "Exists", "effect": "NoExecute"}
        if seconds is not None:
            tol["tolerationSeconds"] = seconds
        spec = {**pod_template("gate-nl")["spec"], "nodeName": node, "tolerations": [tol]}
        return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": NS, "labels": {"app": "gate-nl"}}, "spec": spec}

    k.create(pinned("gate-nl-short", 6))
    k.create(pinned("gate-nl-forever", None))
    wait_for("pods on the node Ready", lambda: len([p for p in k.pods("app=gate-nl") if is_ready(p)]) == 2, timeout=30)

    fk.ready = "False"
    n = wait_for(
        "not-ready NoSchedule + NoExecute taints",
        lambda: (lambda n: n if has_taint(n, TAINT_NOT_READY, "NoSchedule") and has_taint(n, TAINT_NOT_READY, "NoExecute") else None)(k.json("get", "node", node)),
        timeout=30,
        interval=0.1,
    )
    added = parse_time(taint(n, TAINT_NOT_READY, "NoExecute")["timeAdded"])
    disruption = None
    evicted_at = None
    deadline = time.monotonic() + 40
    while evicted_at is None:
        p = k.maybe("get", "pod", "gate-nl-short", "-n", NS)
        if p is not None:
            # Set right before the delete (upstream `addConditionAndDeletePod`).
            disruption = condition(p, "DisruptionTarget") or disruption
        if p is None or p["metadata"].get("deletionTimestamp"):
            evicted_at = time.time()
            break
        expect(time.monotonic() < deadline, "gate-nl-short was never evicted")
        time.sleep(0.1)
    expect(eviction_delay_ok(added, evicted_at, 6.0, 1.5, 15.0), f"eviction {evicted_at - added:.1f}s after the taint (toleration 6s)")
    expect(
        disruption is not None and disruption.get("status") == "True" and disruption.get("reason") == "DeletionByTaintManager",
        f"DisruptionTarget on the evicted pod: {disruption}",
    )
    time.sleep(3)
    forever = k.json("get", "pod", "gate-nl-forever", "-n", NS)
    expect(not forever["metadata"].get("deletionTimestamp"), "a pod tolerating not-ready forever was evicted")

    fk.ready = "True"
    wait_for("condition taints lifted on Ready=True", lambda: not (k.json("get", "node", node)["spec"].get("taints") or []), timeout=30)

    # Lease-only monitoring: no Node status posts at all for longer than the
    # grace period, only Lease renewals -> the node must stay Ready.
    fk.post_node_status = False
    lease_only_hold = grace + LEASE_ONLY_MARGIN
    hold_until = time.monotonic() + lease_only_hold
    samples = 0
    while time.monotonic() < hold_until:
        n = k.json("get", "node", node)
        expect(lease_only_healthy(n), f"node not Ready/untainted {samples} samples into the Lease-only phase: {n['spec'].get('taints')} {condition(n, 'Ready')}")
        samples += 1
        time.sleep(1.0)
    expect(fk.last_renew is not None and time.monotonic() - fk.last_renew < 5, "the fake kubelet stopped renewing its Lease during the Lease-only phase")

    # Now the Lease goes stale too: time from the LAST successful renewal.
    fk.renew_lease = False
    # Let an in-flight tick finish so `last_renew` is final.
    time.sleep(fk.period + 1.0)
    expect(fk.last_renew is not None, "no Lease renewal recorded")
    stale_since = fk.last_renew
    n = wait_for(
        "Ready=Unknown + unreachable taints after the Lease went stale",
        lambda: (lambda n: n if unreachable_marked(n) else None)(k.json("get", "node", node)),
        timeout=grace + LEASE_EXPIRY_LATE + 10,
        interval=0.25,
    )
    stale_after = time.monotonic() - stale_since
    ready = condition(n, "Ready")
    expect(ready.get("reason") == "NodeStatusUnknown", f"Ready condition: {ready}")
    expect(
        lease_expiry_ok(stale_after, grace),
        f"marked Unknown {stale_after:.1f}s after the last Lease renewal: outside [{grace - LEASE_EXPIRY_EARLY:.1f}s, {grace + LEASE_EXPIRY_LATE:.1f}s] for the {grace:.0f}s grace",
    )
    fk.stop()
    wait_for("the node's pods marked not Ready", lambda: (condition(k.json("get", "pod", "gate-nl-forever", "-n", NS), "Ready") or {}).get("status") == "False", timeout=30)
    k.ok("delete", "pod", "gate-nl-forever", "-n", NS, "--grace-period=0", "--force", "--wait=false")
    k.ok("delete", "node", node, "--wait=true", "--timeout=60s")
    return {
        "evictionDelaySeconds": round(evicted_at - added, 1),
        "disruptionTarget": disruption.get("reason"),
        "leaseOnlyHeldSeconds": round(lease_only_hold, 1),
        "leaseOnlySamples": samples,
        "unknownAfterSeconds": round(stale_after, 1),
        "fakeKubeletErrors": fk.errors[:3],
    }


# --- server -------------------------------------------------------------------
def start_server(
    binary: Path, work: Path, port: int, owned: list[subprocess.Popen] | None = None
) -> tuple[subprocess.Popen, Path]:
    """Launches the detached server process group. The handle is appended to
    `owned` (teardown's tracker) right after `Popen`; callers defer
    SIGTERM/SIGINT across the call (`SignalGate`) so no signal can interrupt
    the handoff and orphan the new session."""
    data = work / "data"
    data.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(binary),
        "server",
        "--single-node",
        "--fake-runtime",
        "--enable-agent-join",
        "--data-dir",
        str(data),
        "--bind-addr",
        f"127.0.0.1:{port}",
        "--wal-fdatasync",
        "--allow-volatile-wal",
        "--wal-segment-mib",
        "4",
        "--wal-slots",
        "4",
        "--no-metrics",
        "--no-proxy",
    ]
    with open(work / "server.log", "wb") as log:
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        if owned is not None:
            owned.append(proc)
    return proc, data / "admin.kubeconfig"


def stop_server(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=30)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=10)


def resolve_kubectl(explicit: Path | None) -> Path:
    if explicit:
        return explicit
    sys.path.insert(0, str(REPO_ROOT / "tools" / "kubectl-skew-harness"))
    from skewharness import install  # noqa: E402

    return install.resolve(install.default_cache_dir(), "kubectl", "1.37")


# Upstream default the server uses for joined workers (`--enable-agent-join`,
# `DEFAULT_NODE_LEASE_GRACE`): the NodeLifecycle `node-monitor-grace-period`.
NODE_LEASE_GRACE = 40.0


def pinned_kubectl_version() -> str:
    """The pinned kubectl v1.37 version required for `countsForGate: true`."""
    versions = json.loads((REPO_ROOT / "tools" / "kubectl-skew-harness" / "versions.json").read_text())
    return str(versions["kubectl"]["1.37"]["version"])


PINNED_KUBECTL_VERSION = pinned_kubectl_version()

PROOFS = (
    ("discovery-rbac", lambda c: prove_discovery_rbac(c)),
    ("daemonset", lambda c: prove_daemonset(c)),
    ("statefulset-ordered", lambda c: prove_statefulset_ordered(c)),
    ("statefulset-parallel", lambda c: prove_statefulset_parallel(c)),
    ("job", lambda c: prove_job(c)),
    ("pdb", lambda c: prove_pdb(c)),
    ("nodelifecycle", lambda c: prove_nodelifecycle(c, NODE_LEASE_GRACE)),
)


class UnknownProof(Exception):
    pass


class SignalInterrupt(BaseException):
    """Raised on SIGTERM/SIGINT so `finally:` always stops the server group."""

    def __init__(self, signum: int) -> None:
        self.signum = signum
        try:
            name = signal.Signals(signum).name
        except ValueError:
            name = f"signal {signum}"
        super().__init__(f"interrupted by {name} ({signum})")


class SignalGate:
    """Unified SIGTERM/SIGINT handler with an explicit defer state.

    Every signal is recorded (`pending` keeps the FIRST one). `SignalInterrupt`
    is raised at most ONCE (`raised` latches) and only while the run body is
    `armed()` and no launch handoff (`with gate:`) is in progress; a signal
    during the handoff is deferred and raised when it completes, so the server
    handle is always registered in teardown's owned-process tracker first.

    Outside the armed region (the `except` clauses, entry into `finally:`, and
    the window before `SIG_IGN` is installed for BOTH signals) a signal is only
    recorded, never raised, so a second signal can never skip teardown.
    (`pthread_sigmask` is not used: it only masks the calling thread, and a
    process-directed signal would then be delivered to a helper thread.)"""

    def __init__(self) -> None:
        self.depth = 0
        self.is_armed = False
        self.raised = False
        self.pending: int | None = None

    def handle(self, signum: int, _frame) -> None:
        if self.pending is None:
            self.pending = signum
        self._raise_pending()

    def _raise_pending(self) -> None:
        if self.is_armed and not self.depth and not self.raised and self.pending is not None:
            self.raised = True
            raise SignalInterrupt(self.pending)

    def armed(self) -> "_ArmedRegion":
        """The run body: a recorded signal raises `SignalInterrupt` here."""
        return _ArmedRegion(self)

    def __enter__(self) -> "SignalGate":
        self.depth += 1
        return self

    def __exit__(self, *_exc) -> bool:
        self.depth -= 1
        self._raise_pending()
        return False


class _ArmedRegion:
    """`SignalGate.armed()`: arms on entry (raising a signal recorded before
    it) and disarms FIRST on exit. A raise from either method propagates out of
    the `with` statement, i.e. still inside the caller's `try:` body."""

    def __init__(self, gate: SignalGate) -> None:
        self.gate = gate

    def __enter__(self) -> SignalGate:
        self.gate.is_armed = True
        self.gate._raise_pending()
        return self.gate

    def __exit__(self, *_exc) -> bool:
        self.gate.is_armed = False
        return False


def own(owned: list[subprocess.Popen], proc) -> None:
    """Registers `proc` for teardown exactly once."""
    if not any(p is proc for p in owned):
        owned.append(proc)


def select_proofs(only: list[str], names: list[str]) -> list[str]:
    """The proofs to run, in suite order; every `--only` name must exist."""
    unknown = [n for n in only if n not in names]
    if unknown:
        raise UnknownProof(f"unknown --only proof(s) {unknown}; known: {names}")
    return [n for n in names if not only or n in only]


def gate_ok(failures: list[str], selected: list[str], completed: list[str]) -> bool:
    """True only when at least one proof was selected, EVERY selected proof
    completed normally, and nothing failed."""
    return len(selected) > 0 and not failures and len(completed) == len(selected) and sorted(completed) == sorted(selected)


def counts_for_gate(ok: bool, full_suite: bool, kubectl_version: str | None) -> bool:
    """True only when the full suite passed against the pinned v1.37.3 kubectl."""
    return ok and full_suite and kubectl_version == PINNED_KUBECTL_VERSION


def write_report(report: dict, path: Path | None) -> None:
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2) + "\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server-bin", type=Path, help="release rustkube-server-single binary")
    ap.add_argument("--kubectl", type=Path, help="kubectl binary (default: the pinned v1.37 of the skew harness)")
    ap.add_argument("--report", type=Path, help="write the JSON report here")
    ap.add_argument("--work-dir", type=Path, help="keep server data and logs here (default: a removed temp dir)")
    ap.add_argument("--only", action="append", default=[], help="run only these proofs (repeatable; debugging)")
    ap.add_argument("--self-test", action="store_true", help="run the harness unit tests and exit")
    args = ap.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    names = [n for n, _ in PROOFS]
    try:
        selected = select_proofs(args.only, names)
    except UnknownProof as e:
        write_report({"gate": "controllers-workloads", "ok": False, "countsForGate": False, "failures": [str(e)], "proofs": {}}, args.report)
        print(f"FAIL {e}", file=sys.stderr)
        return 2
    full_suite = selected == names
    if args.server_bin is None:
        ap.error("--server-bin is required")
    binary = args.server_bin.resolve()
    if not os.access(binary, os.X_OK):
        raise SystemExit(f"not an executable: {binary}")
    kubectl = resolve_kubectl(args.kubectl)
    work = args.work_dir or Path(tempfile.mkdtemp(prefix="controllers-workloads-"))
    work.mkdir(parents=True, exist_ok=True)
    kube_log: list[dict] = []
    proofs = dict(PROOFS)
    completed: list[str] = []
    ok = False
    report: dict = {
        "gate": "controllers-workloads",
        "ok": False,
        "countsForGate": False,
        "selectedProofs": selected,
        "serverBinary": {"path": str(binary), "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()},
        "failures": [],
        "proofs": {},
        "standIns": [
            "--fake-runtime: a Job container's exit is written through pods/status by the gate",
            "FakeKubelet: Lease, Ready condition, pod Running/Ready status and final grace-0 deletes of the extra nodes",
            "PvBinder: binds StatefulSet claim-template PVCs to pre-bound CSI PVs (PV binder: build-graph node rk-controllers-storage)",
        ],
    }
    prev_handlers: dict[int, object] = {}
    interrupted_sig: int | None = None
    proc: subprocess.Popen | None = None
    # Every launched server process group; teardown stops each one.
    owned: list[subprocess.Popen] = []
    started = time.monotonic()
    ctx = None
    gate = SignalGate()

    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGTERM, signal.SIGINT):
            prev_handlers[sig] = signal.signal(sig, gate.handle)
    try:
        # `SignalInterrupt` is raised only inside this armed region (at most
        # once); anywhere else a signal is recorded in `gate.pending`.
        with gate.armed():
            # A signal during launch is deferred until the handle is owned.
            with gate:
                proc, kubeconfig = start_server(binary, work, free_port(), owned)
                own(owned, proc)
            k = Kubectl(kubectl, kubeconfig, work / "kubectl-cache", kube_log)
            report["kubectlVersion"] = json.loads(
                subprocess.run([str(kubectl), "version", "--client", "-o", "json"], capture_output=True, text=True, check=True).stdout
            )["clientVersion"]["gitVersion"]

            def ready():
                if proc.poll() is not None:
                    raise Failure(f"server exited with {proc.returncode}: see {work / 'server.log'}")
                return kubeconfig.exists() and k.run("get", "--raw", "/readyz").returncode == 0

            wait_for("the server to be ready", ready, timeout=90)
            report["serverVersion"] = k.raw("/version")["gitVersion"]
            nodes = k.json("get", "nodes")["items"]
            expect(len(nodes) == 1, f"nodes at start: {[n['metadata']['name'] for n in nodes]}")
            ctx = Ctx(k, kubectl, kubeconfig, work, nodes[0]["metadata"]["name"])
            kube_log.clear()
            for name in selected:
                proof = proofs[name]
                mark = len(kube_log)
                entry: dict = {"ok": False}
                t0 = time.monotonic()
                try:
                    entry.update(proof(ctx))
                    entry["ok"] = True
                    completed.append(name)
                except Exception as e:  # noqa: BLE001 - ANY error fails the proof (never a silent pass)
                    report["failures"].append(f"{name}: {type(e).__name__}: {e}")
                finally:
                    ctx.stop_kubelets()
                entry["seconds"] = round(time.monotonic() - t0, 1)
                entry["requests"] = len(kube_log) - mark
                report["proofs"][name] = entry
                if proc.poll() is not None:
                    report["failures"].append(f"server exited with {proc.returncode} during {name}")
                    break
            log = (work / "server.log").read_text(errors="replace")
            panics = [line for line in log.splitlines() if "panicked at" in line]
            expect(not panics, f"server panicked: {panics[:2]}")
    except SignalInterrupt as e:
        interrupted_sig = e.signum
        report["failures"].append(str(e))
    except Failure as e:
        report["failures"].append(str(e))
    except Exception as e:  # noqa: BLE001 - an unexpected error is a failure, never a pass
        report["failures"].append(f"{type(e).__name__}: {e}")
    finally:
        # The gate is disarmed: from the `except` clauses on, a SIGTERM/SIGINT
        # is only recorded (never raised), including between the two `SIG_IGN`
        # installs below. Ignore further signals while tearing down so
        # `stop_server` and report writing always finish before restoring the
        # caller's handlers.
        for sig in prev_handlers:
            signal.signal(sig, signal.SIG_IGN)
        try:
            if ctx is not None:
                ctx.stop_kubelets()
            for p in owned:
                stop_server(p)
            if interrupted_sig is None and gate.pending is not None:
                # A signal recorded outside the armed region still fails the run.
                interrupted_sig = gate.pending
                report["failures"].append(str(SignalInterrupt(gate.pending)))
            report["seconds"] = round(time.monotonic() - started, 1)
            report["completedProofs"] = list(completed)
            ok = gate_ok(report["failures"], selected, completed)
            if not ok and not report["failures"]:
                report["failures"].append(f"only {len(completed)}/{len(selected)} selected proofs completed")
            report["ok"] = ok
            report["countsForGate"] = counts_for_gate(ok, full_suite, report.get("kubectlVersion"))
            report["requestLog"] = kube_log[-60:] if not ok else []
            write_report(report, args.report)
            if not ok:
                log_path = work / "server.log"
                if log_path.exists():
                    sys.stderr.write(f"--- last lines of {log_path} ---\n" + "\n".join(log_path.read_text(errors="replace").splitlines()[-40:]) + "\n")
            if args.work_dir is None and ok:
                shutil.rmtree(work, ignore_errors=True)
        finally:
            for sig, prev in prev_handlers.items():
                signal.signal(sig, prev)
    print(
        "controllers-workloads: "
        + ", ".join(f"{n}={'ok' if e['ok'] else 'FAIL'} ({e['seconds']}s)" for n, e in report["proofs"].items())
        + f" [{report['seconds']}s, {report.get('kubectlVersion', '?')} -> {report.get('serverVersion', '?')}]"
    )
    for f in report["failures"]:
        print(f"FAIL {f}", file=sys.stderr)
    if interrupted_sig is not None:
        return 128 + interrupted_sig
    return 0 if ok else 1


# --- self tests ---------------------------------------------------------------
class SelfTest(unittest.TestCase):
    def test_table_row_multiword_headers(self):
        out = (
            "NAME       DESIRED   CURRENT   READY   UP-TO-DATE   AVAILABLE   NODE SELECTOR   AGE\n"
            "gate-ds    2         2         1       2            1           <none>          9s\n"
        )
        row = table_row(out, "gate-ds")
        self.assertEqual(row["DESIRED"], "2")
        self.assertEqual(row["READY"], "1")
        self.assertEqual(row["UP-TO-DATE"], "2")
        self.assertEqual(row["NODE SELECTOR"], "<none>")
        pdb = "NAME       MIN AVAILABLE   MAX UNAVAILABLE   ALLOWED DISRUPTIONS   AGE\ngate-pdb   1               N/A               1                     3s\n"
        row = table_row(pdb, "gate-pdb")
        self.assertEqual(row["MIN AVAILABLE"], "1")
        self.assertEqual(row["ALLOWED DISRUPTIONS"], "1")
        with self.assertRaises(Failure):
            table_row(out, "missing")
        with self.assertRaises(Failure):
            table_row("", "x")

    def test_parse_watch_stream(self):
        text = '{"type": "ADDED", "object": {"a": 1}}\n{\n "type": "MODIFIED",\n "object": {}\n}\n{"type": "DEL'
        evs = parse_watch_stream(text)
        self.assertEqual([e["type"] for e in evs], ["ADDED", "MODIFIED"])
        self.assertEqual(parse_watch_stream(""), [])

    def test_rolling_update_order(self):
        def ev(t, name, uid, rev, ready=False, deleting=False):
            md = {"name": name, "uid": uid, "labels": {"controller-revision-hash": rev}}
            if deleting:
                md["deletionTimestamp"] = "2026-12-05T10:00:00Z"
            conds = [{"type": "Ready", "status": "True" if ready else "False"}]
            return {"type": t, "object": {"metadata": md, "status": {"conditions": conds}}}

        old = {0: "u0", 1: "u1"}
        good = [
            ev("MODIFIED", "w-1", "u1", "a", ready=True, deleting=True),
            ev("DELETED", "w-1", "u1", "a"),
            ev("ADDED", "w-1", "n1", "b"),
            ev("MODIFIED", "w-1", "n1", "b", ready=True),
            ev("MODIFIED", "w-0", "u0", "a", ready=True, deleting=True),
            ev("DELETED", "w-0", "u0", "a"),
            ev("ADDED", "w-0", "n0", "b"),
        ]
        self.assertEqual(rolling_update_order(good, old, "b"), ([1, 0], []))
        early = [
            ev("DELETED", "w-1", "u1", "a"),
            ev("ADDED", "w-1", "n1", "b"),
            ev("DELETED", "w-0", "u0", "a"),
            ev("MODIFIED", "w-1", "n1", "b", ready=True),
        ]
        order, violations = rolling_update_order(early, old, "b")
        self.assertEqual(order, [1, 0])
        self.assertEqual(len(violations), 1)
        wrong = [ev("DELETED", "w-0", "u0", "a"), ev("DELETED", "w-1", "u1", "a")]
        self.assertEqual(rolling_update_order(wrong, old, "b")[0], [0, 1])
        self.assertEqual(rolling_update_order([], old, "b"), ([], []))

    def test_eviction_delay_window(self):
        self.assertTrue(eviction_delay_ok(100.0, 106.2, 6.0, 1.5, 15.0))
        self.assertTrue(eviction_delay_ok(100.0, 104.6, 6.0, 1.5, 15.0))
        self.assertFalse(eviction_delay_ok(100.0, 100.5, 6.0, 1.5, 15.0))
        self.assertFalse(eviction_delay_ok(100.0, 122.0, 6.0, 1.5, 15.0))

    def test_taints_conditions_and_readiness(self):
        node = {"spec": {"taints": [{"key": TAINT_NOT_READY, "effect": "NoExecute", "timeAdded": "2026-12-05T10:00:00Z"}]}}
        self.assertTrue(has_taint(node, TAINT_NOT_READY, "NoExecute"))
        self.assertFalse(has_taint(node, TAINT_NOT_READY, "NoSchedule"))
        self.assertFalse(has_taint({"spec": {}}, TAINT_NOT_READY, "NoExecute"))
        self.assertEqual(taint(node, TAINT_NOT_READY, "NoExecute")["timeAdded"], "2026-12-05T10:00:00Z")
        pod = {"metadata": {}, "status": {"conditions": [{"type": "Ready", "status": "True"}]}}
        self.assertTrue(is_ready(pod))
        pod["metadata"]["deletionTimestamp"] = "x"
        self.assertFalse(is_ready(pod))
        self.assertFalse(is_ready({"metadata": {}, "status": {}}))
        self.assertTrue(owned_by({"metadata": {"ownerReferences": [{"kind": "Job", "uid": "u"}]}}, "Job", "u"))
        self.assertFalse(owned_by({"metadata": {}}, "Job", "u"))

    def test_time_parsing(self):
        self.assertEqual(parse_time("1970-01-01T00:00:10Z"), 10.0)
        self.assertAlmostEqual(parse_time("1970-01-01T00:00:10.250000Z"), 10.25)
        self.assertAlmostEqual(parse_time(now_micro()), time.time(), delta=5)
        self.assertAlmostEqual(parse_time(now_rfc3339()), time.time(), delta=5)

    def test_expect_raises_even_when_optimized(self):
        with self.assertRaises(Failure):
            expect(False, "boom")
        expect(True, "fine")
        with self.assertRaises(Failure):
            wait_for("never", lambda: None, timeout=0.3, interval=0.05)
        self.assertEqual(wait_for("now", lambda: 7, timeout=1), 7)

    def test_manifests(self):
        s = statefulset("x", "OrderedReady", claims=True)
        self.assertEqual(s["spec"]["podManagementPolicy"], "OrderedReady")
        self.assertEqual(s["spec"]["volumeClaimTemplates"][0]["metadata"]["name"], "data")
        p = statefulset("y", "Parallel", claims=False, nodeSelector={"a": "b"})
        self.assertNotIn("volumeClaimTemplates", p["spec"])
        self.assertEqual(p["spec"]["template"]["spec"]["nodeSelector"], {"a": "b"})
        self.assertEqual([n for n, _ in PROOFS], ["discovery-rbac", "daemonset", "statefulset-ordered", "statefulset-parallel", "job", "pdb", "nodelifecycle"])


    # --- Astra R1 P1-6: Lease-only monitoring + the tight 40s-vs-50s bound -----
    def test_fake_kubelet_decouples_lease_from_node_status(self):
        fk = FakeKubelet(None, "n")  # type: ignore[arg-type]
        calls: list[str] = []
        fk.renew = lambda: calls.append("lease")  # type: ignore[method-assign]
        fk.post_status = lambda: calls.append("status")  # type: ignore[method-assign]
        fk.sync_pods = lambda: calls.append("pods")  # type: ignore[method-assign]
        fk.tick()
        self.assertEqual(calls, ["lease", "status", "pods"])
        calls.clear()
        fk.post_node_status = False  # Lease-only phase
        fk.tick()
        fk.tick()
        self.assertEqual(calls, ["lease", "pods", "lease", "pods"])
        calls.clear()
        fk.renew_lease = False  # stale Lease, no status either
        fk.tick()
        self.assertEqual(calls, ["pods"])
        calls.clear()
        fk.post_node_status = True  # status without a Lease is possible too
        fk.tick()
        self.assertEqual(calls, ["status", "pods"])

    def test_lease_expiry_window_separates_40s_from_50s(self):
        grace = NODE_LEASE_GRACE
        self.assertEqual(grace, 40.0)
        for ok in (38.0, 40.0, 41.3, 46.5):
            self.assertTrue(lease_expiry_ok(ok, grace), ok)
        for bad in (37.9, 46.6, 48.0, 50.0, 52.0, 85.0):
            self.assertFalse(lease_expiry_ok(bad, grace), bad)
        # Upstream's 50s default can never pass the 40s window.
        self.assertLess(grace + LEASE_EXPIRY_LATE, 48.0)
        self.assertFalse(lease_expiry_ok(50.0 - LEASE_EXPIRY_EARLY + 0.5, grace))
        # The Lease-only phase outlasts the grace period (> 45s).
        self.assertGreater(grace + LEASE_ONLY_MARGIN, 45.0)

    def test_lease_only_and_unreachable_predicates(self):
        def node(status, taints=()):
            return {"spec": {"taints": [{"key": k, "effect": e} for k, e in taints]}, "status": {"conditions": [{"type": "Ready", "status": status}]}}

        self.assertTrue(lease_only_healthy(node("True")))
        self.assertTrue(lease_only_healthy(node("True", [("example.com/x", "NoSchedule")])))
        self.assertFalse(lease_only_healthy(node("Unknown")))
        self.assertFalse(lease_only_healthy({"spec": {}, "status": {}}))
        for key in (TAINT_NOT_READY, TAINT_UNREACHABLE):
            for eff in ("NoSchedule", "NoExecute"):
                self.assertFalse(lease_only_healthy(node("True", [(key, eff)])), (key, eff))
        both = [(TAINT_UNREACHABLE, "NoSchedule"), (TAINT_UNREACHABLE, "NoExecute")]
        self.assertTrue(unreachable_marked(node("Unknown", both)))
        self.assertFalse(unreachable_marked(node("Unknown", both[:1])))
        self.assertFalse(unreachable_marked(node("True", both)))

    # --- Astra R1 P1-5: no `ok: true` without every selected proof ------------
    def test_select_proofs_validates_names(self):
        names = [n for n, _ in PROOFS]
        self.assertEqual(select_proofs([], names), names)
        self.assertEqual(select_proofs(["pdb", "daemonset"], names), ["daemonset", "pdb"])
        for bad in (["nodelifecyle"], ["bogus"], ["pdb", "bogus"], [""]):
            with self.assertRaises(UnknownProof):
                select_proofs(bad, names)

    def test_gate_ok_requires_every_selected_proof(self):
        self.assertTrue(gate_ok([], ["a", "b"], ["a", "b"]))
        self.assertFalse(gate_ok([], [], []))
        self.assertFalse(gate_ok([], ["a", "b"], ["a"]))
        self.assertFalse(gate_ok([], ["a"], []))
        self.assertFalse(gate_ok(["a: boom"], ["a"], ["a"]))
        self.assertFalse(gate_ok([], ["a", "b"], ["a", "a"]))

    def _main_report(self, argv: list[str]) -> tuple[int, dict]:
        with tempfile.TemporaryDirectory() as d:
            report = Path(d) / "report.json"
            work = Path(d) / "work"
            work.mkdir()
            (work / "server.log").write_text("")
            kubeconfig = work / "admin.kubeconfig"
            kubeconfig.write_text("")
            mod = sys.modules[__name__]

            class Proc:
                returncode = None
                pid = -1

                def poll(self):
                    return None

            with unittest.mock.patch.object(mod, "start_server", lambda *a: (Proc(), kubeconfig)), unittest.mock.patch.object(
                mod, "stop_server", lambda proc: None
            ), unittest.mock.patch.object(mod, "resolve_kubectl", lambda explicit: Path(sys.executable)), unittest.mock.patch.object(
                mod, "free_port", lambda: 1
            ):
                rc = main(["--server-bin", sys.executable, "--work-dir", str(work), "--report", str(report), *argv])
            return rc, json.loads(report.read_text())

    def test_only_unknown_proof_exits_2_with_ok_false(self):
        for bogus in ("bogus", "nodelifecyle"):
            rc, rep = self._main_report(["--only", bogus])
            self.assertEqual(rc, 2)
            self.assertIs(rep["ok"], False)
            self.assertIs(rep["countsForGate"], False)
            self.assertEqual(rep["proofs"], {})

    def test_kubectl_version_failure_writes_ok_false(self):
        def broken(*a, **kw):
            raise subprocess.CalledProcessError(1, ["kubectl", "version", "--client"], stderr="boom")

        with unittest.mock.patch.object(subprocess, "run", broken):
            rc, rep = self._main_report([])
        self.assertEqual(rc, 1)
        self.assertIs(rep["ok"], False)
        self.assertIs(rep["countsForGate"], False)
        self.assertTrue(any("CalledProcessError" in f for f in rep["failures"]), rep["failures"])
        self.assertEqual(rep["completedProofs"], [])

    def _fake_cluster(self, proofs, kubectl_version: str = PINNED_KUBECTL_VERSION):
        class K:
            def __init__(self, *a):
                pass

            def run(self, *a, **kw):
                return subprocess.CompletedProcess(list(a), 0, "", "")

            def raw(self, path):
                return {"gitVersion": "v1.37.3-rk"}

            def json(self, *a):
                return {"items": [{"metadata": {"name": "cp"}}]}

        version = subprocess.CompletedProcess([], 0, json.dumps({"clientVersion": {"gitVersion": kubectl_version}}), "")
        mod = sys.modules[__name__]
        return (
            unittest.mock.patch.object(mod, "Kubectl", K),
            unittest.mock.patch.object(mod, "PROOFS", proofs),
            unittest.mock.patch.object(subprocess, "run", lambda *a, **kw: version),
        )

    def _run_fake(self, proofs, argv, kubectl_version: str = PINNED_KUBECTL_VERSION):
        p1, p2, p3 = self._fake_cluster(proofs, kubectl_version=kubectl_version)
        with p1, p2, p3:
            return self._main_report(argv)

    def test_unexpected_exception_writes_ok_false(self):
        def boom(c):
            raise AttributeError("'NoneType' object has no attribute 'x'")

        def fine(c):
            return {"x": 1}

        rc, rep = self._run_fake((("fine", fine), ("boom", boom)), [])
        self.assertEqual(rc, 1)
        self.assertIs(rep["ok"], False)
        self.assertIs(rep["countsForGate"], False)
        self.assertEqual(rep["completedProofs"], ["fine"])
        self.assertTrue(any("AttributeError" in f for f in rep["failures"]), rep["failures"])
        self.assertIs(rep["proofs"]["boom"]["ok"], False)

    def test_full_and_subset_runs(self):
        def fine(c):
            return {"x": 1}

        proofs = (("a", fine), ("b", fine))
        rc, rep = self._run_fake(proofs, [])
        self.assertEqual(rc, 0)
        self.assertIs(rep["ok"], True)
        self.assertIs(rep["countsForGate"], True)
        self.assertEqual(rep["completedProofs"], ["a", "b"])
        rc, rep = self._run_fake(proofs, ["--only", "b"])
        self.assertEqual(rc, 0)
        self.assertIs(rep["ok"], True)
        self.assertIs(rep["countsForGate"], False, "a subset never counts for the gate")
        self.assertEqual(list(rep["proofs"]), ["b"])

    # --- Astra R2 P2-1 & P2-2: pinned kubectl gate check + SIGTERM/SIGINT ----
    def test_counts_for_gate_requires_pinned_v137_kubectl(self):
        self.assertEqual(PINNED_KUBECTL_VERSION, "v1.37.3")
        self.assertTrue(counts_for_gate(True, True, "v1.37.3"))
        self.assertFalse(counts_for_gate(True, True, "v1.36.7"))
        self.assertFalse(counts_for_gate(True, True, "v1.38.0-beta.0"))
        self.assertFalse(counts_for_gate(True, True, None))
        self.assertFalse(counts_for_gate(True, False, "v1.37.3"))
        self.assertFalse(counts_for_gate(False, True, "v1.37.3"))

        def fine(c):
            return {"x": 1}

        proofs = (("a", fine),)
        for wrong_ver in ("v1.36.7", "v1.38.0-beta.0", "v1.37.2"):
            rc, rep = self._run_fake(proofs, ["--kubectl", sys.executable], kubectl_version=wrong_ver)
            self.assertEqual(rc, 0)
            self.assertIs(rep["ok"], True)
            self.assertEqual(rep["kubectlVersion"], wrong_ver)
            self.assertIs(rep["countsForGate"], False, f"{wrong_ver} must not count for gate")
        rc, rep = self._run_fake(proofs, ["--kubectl", sys.executable], kubectl_version="v1.37.3")
        self.assertEqual(rc, 0)
        self.assertIs(rep["ok"], True)
        self.assertIs(rep["countsForGate"], True)

    def test_sigterm_and_sigint_stop_server_and_restore_handlers(self):
        mod = sys.modules[__name__]
        for sig in (signal.SIGTERM, signal.SIGINT):
            prev_before = signal.getsignal(sig)
            stopped: list[object] = []
            ran_second: list[bool] = []

            def send_sig(c, _sig=sig):
                os.kill(os.getpid(), _sig)
                return {}

            def second(c):
                ran_second.append(True)
                return {}

            proofs = (("first", send_sig), ("second", second))
            p1, p2, p3 = self._fake_cluster(proofs)
            with tempfile.TemporaryDirectory() as d:
                report = Path(d) / "report.json"
                work = Path(d) / "work"
                work.mkdir()
                (work / "server.log").write_text("")
                kubeconfig = work / "admin.kubeconfig"
                kubeconfig.write_text("")

                class Proc:
                    returncode = None
                    pid = -1

                    def poll(self):
                        return None

                proc = Proc()
                with p1, p2, p3, unittest.mock.patch.object(
                    mod, "start_server", lambda *a, _p=proc: (_p, kubeconfig)
                ), unittest.mock.patch.object(
                    mod, "stop_server", lambda p: stopped.append(p)
                ), unittest.mock.patch.object(
                    mod, "resolve_kubectl", lambda explicit: Path(sys.executable)
                ), unittest.mock.patch.object(
                    mod, "free_port", lambda: 1
                ):
                    rc = main(["--server-bin", sys.executable, "--work-dir", str(work), "--report", str(report)])
                rep = json.loads(report.read_text())

            self.assertEqual(signal.getsignal(sig), prev_before, f"{sig.name} handler not restored")
            self.assertEqual(stopped, [proc], f"stop_server not called on {sig.name}")
            self.assertEqual(ran_second, [], f"subsequent proof ran after {sig.name}")
            self.assertEqual(rc, 128 + int(sig))
            self.assertIs(rep["ok"], False)
            self.assertIs(rep["countsForGate"], False)
            self.assertTrue(any(sig.name in f for f in rep["failures"]), rep["failures"])

    def test_sigterm_terminates_real_server_process_group(self):
        mod = sys.modules[__name__]
        real_proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            start_new_session=True,
        )
        try:
            def send_sigterm(c):
                os.kill(os.getpid(), signal.SIGTERM)
                return {}

            proofs = (("sigterm", send_sigterm),)
            p1, p2, p3 = self._fake_cluster(proofs)
            with tempfile.TemporaryDirectory() as d:
                report = Path(d) / "report.json"
                work = Path(d) / "work"
                work.mkdir()
                (work / "server.log").write_text("")
                kubeconfig = work / "admin.kubeconfig"
                kubeconfig.write_text("")
                with p1, p2, p3, unittest.mock.patch.object(
                    mod, "start_server", lambda *a: (real_proc, kubeconfig)
                ), unittest.mock.patch.object(
                    mod, "resolve_kubectl", lambda explicit: Path(sys.executable)
                ), unittest.mock.patch.object(
                    mod, "free_port", lambda: 1
                ):
                    rc = main(["--server-bin", sys.executable, "--work-dir", str(work), "--report", str(report)])
                rep = json.loads(report.read_text())
            self.assertEqual(rc, 128 + int(signal.SIGTERM))
            self.assertIsNotNone(real_proc.poll(), "detached server process group survived SIGTERM")
            self.assertIs(rep["ok"], False)
            self.assertIs(rep["countsForGate"], False)
        finally:
            stop_server(real_proc)

    # Runs `main()` in a fresh interpreter whose `start_server` launches a
    # REAL detached process group (a sleeping stand-in server binary) and
    # SIGTERMs the harness at `mode`: right after `Popen` inside the launch
    # ("popen") or right as `start_server()` returns ("return").
    LAUNCH_SIGTERM_DRIVER = r"""
import importlib.util, os, signal, subprocess, sys
spec = importlib.util.spec_from_file_location("cw_harness", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
sys.modules["cw_harness"] = mod
spec.loader.exec_module(mod)
mode, pid_file = sys.argv[2], sys.argv[3]
real_popen, real_start = subprocess.Popen, mod.start_server

def popen(*a, **kw):
    p = real_popen(*a, **kw)
    with open(pid_file, "w") as f:
        f.write(str(p.pid))
    if mode == "popen":
        os.kill(os.getpid(), signal.SIGTERM)
    return p

def start(*a, **kw):
    out = real_start(*a, **kw)
    if mode == "return":
        os.kill(os.getpid(), signal.SIGTERM)
    return out

mod.subprocess.Popen = popen
mod.start_server = start
sys.exit(mod.main(sys.argv[4:]))
"""

    def test_sigterm_during_server_launch_never_orphans_process_group(self):
        for mode in ("popen", "return"):
            with tempfile.TemporaryDirectory() as d:
                server = Path(d) / "fake-server"
                server.write_text("#!/bin/sh\nexec sleep 60\n")
                server.chmod(0o755)
                pid_file = Path(d) / "server.pid"
                report = Path(d) / "report.json"
                work = Path(d) / "work"
                pid = None
                try:
                    res = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            "-c",
                            self.LAUNCH_SIGTERM_DRIVER,
                            str(Path(__file__).resolve()),
                            mode,
                            str(pid_file),
                            "--server-bin",
                            str(server),
                            "--kubectl",
                            sys.executable,
                            "--work-dir",
                            str(work),
                            "--report",
                            str(report),
                        ],
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )
                    self.assertTrue(pid_file.exists(), f"{mode}: server never launched: {res.stderr[-800:]}")
                    pid = int(pid_file.read_text())
                    self.assertEqual(res.returncode, 128 + int(signal.SIGTERM), f"{mode}: {res.stderr[-800:]}")
                    alive = True
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        alive = False
                    self.assertFalse(alive, f"{mode}: SIGTERM during launch orphaned server pid {pid}")
                    rep = json.loads(report.read_text())
                    self.assertIs(rep["ok"], False)
                    self.assertIs(rep["countsForGate"], False)
                    self.assertTrue(any("SIGTERM" in f for f in rep["failures"]), rep["failures"])
                finally:
                    if pid is not None:
                        try:
                            os.killpg(pid, signal.SIGKILL)
                        except (ProcessLookupError, PermissionError):
                            pass

    def test_signal_gate_defers_until_handoff_completes(self):
        gate = SignalGate()
        owned: list[object] = []
        handle = object()
        with self.assertRaises(SignalInterrupt) as cm:
            with gate.armed():
                with gate:
                    gate.handle(int(signal.SIGTERM), None)
                    gate.handle(int(signal.SIGINT), None)
                    own(owned, handle)
                    own(owned, handle)
        self.assertEqual(cm.exception.signum, int(signal.SIGTERM))
        self.assertEqual(owned, [handle], "handle registered exactly once before the deferred signal")
        self.assertFalse(gate.is_armed, "leaving the armed region disarms the gate")
        # Latched: after the first raise, later signals are recorded only.
        gate.handle(int(signal.SIGINT), None)
        gate.handle(int(signal.SIGTERM), None)
        self.assertEqual(gate.pending, int(signal.SIGTERM), "the FIRST signal is kept")

        # Armed body (no handoff): the first signal raises immediately, once.
        gate = SignalGate()
        with self.assertRaises(SignalInterrupt) as cm:
            with gate.armed():
                gate.handle(int(signal.SIGINT), None)
        self.assertEqual(cm.exception.signum, int(signal.SIGINT))
        with gate.armed():
            gate.handle(int(signal.SIGTERM), None)

        # Outside the armed region (except clauses, teardown) a signal is only
        # recorded; one recorded before arming raises on entry.
        gate = SignalGate()
        gate.handle(int(signal.SIGINT), None)
        gate.handle(int(signal.SIGTERM), None)
        self.assertEqual(gate.pending, int(signal.SIGINT))
        with self.assertRaises(SignalInterrupt) as cm:
            with gate.armed():
                self.fail("armed body must not run with a recorded signal")
        self.assertEqual(cm.exception.signum, int(signal.SIGINT))

    # Astra R4 P2: runs `main()` in a fresh interpreter (`-O0`/`-O`/`-OO`)
    # with a stand-in server handle. `FIRST` is delivered during the server
    # launch; the signal whose handler is still the gate's is delivered
    # immediately after teardown's first `SIG_IGN` install (one signal
    # ignored, the other still handled).
    SECOND_SIGNAL_DRIVER = r"""
import importlib.util, os, signal, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("cw_harness", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
sys.modules["cw_harness"] = mod
spec.loader.exec_module(mod)
first = signal.Signals[sys.argv[2]]
stops = Path(sys.argv[3])
work = Path(sys.argv[4])
kubeconfig = work / "admin.kubeconfig"

class Proc:
    returncode = None
    pid = -1

    def poll(self):
        return None

def start(*a, **kw):
    os.kill(os.getpid(), first)
    return Proc(), kubeconfig

def stop(proc):
    with open(stops, "a") as f:
        print(type(proc).__name__, file=f)

real_signal = signal.signal
sent = []

def install(sig, handler):
    prev = real_signal(sig, handler)
    if handler is signal.SIG_IGN and not sent:
        # The signal whose handler is still the gate's (not yet ignored).
        second = signal.SIGINT if sig == signal.SIGTERM else signal.SIGTERM
        sent.append(second.name)
        os.kill(os.getpid(), second)
    return prev

signal.signal = install
mod.start_server = start
mod.stop_server = stop
mod.resolve_kubectl = lambda explicit: Path(sys.executable)
mod.free_port = lambda: 1
try:
    rc = mod.main(sys.argv[5:])
except BaseException as e:
    print(f"ESCAPED {type(e).__name__}: {e}", file=sys.stderr)
    sys.exit(99)
print(f"SENT {sent} RC {rc}", file=sys.stderr)
sys.exit(rc)
"""

    def test_second_signal_during_teardown_never_skips_cleanup(self):
        for flags in ([], ["-O"], ["-OO"]):
            for first in (signal.SIGTERM, signal.SIGINT):
                label = f"{' '.join(flags) or '-O0'} {first.name}"
                with tempfile.TemporaryDirectory() as d:
                    stops = Path(d) / "stops.txt"
                    report = Path(d) / "report.json"
                    work = Path(d) / "work"
                    work.mkdir()
                    (work / "server.log").write_text("")
                    (work / "admin.kubeconfig").write_text("")
                    res = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            *flags,
                            "-c",
                            self.SECOND_SIGNAL_DRIVER,
                            str(Path(__file__).resolve()),
                            first.name,
                            str(stops),
                            str(work),
                            "--server-bin",
                            sys.executable,
                            "--kubectl",
                            sys.executable,
                            "--work-dir",
                            str(work),
                            "--report",
                            str(report),
                        ],
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )
                    self.assertNotIn("ESCAPED", res.stderr, f"{label}: {res.stderr[-800:]}")
                    self.assertIn("SENT ['SIGINT']", res.stderr, f"{label}: second signal never sent: {res.stderr[-800:]}")
                    self.assertEqual(res.returncode, 128 + int(first), f"{label}: {res.stderr[-800:]}")
                    self.assertTrue(stops.exists(), f"{label}: stop_server never called")
                    self.assertEqual(stops.read_text().splitlines(), ["Proc"], f"{label}: stop_server calls")
                    self.assertTrue(report.exists(), f"{label}: failure report not written")
                    rep = json.loads(report.read_text())
                    self.assertIs(rep["ok"], False)
                    self.assertIs(rep["countsForGate"], False)
                    self.assertTrue(any(first.name in f for f in rep["failures"]), f"{label}: {rep['failures']}")


if __name__ == "__main__":
    raise SystemExit(main())
