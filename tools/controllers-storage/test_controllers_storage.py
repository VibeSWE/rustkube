#!/usr/bin/env python3
"""Release gate of build-graph node `rk-controllers-storage`.

Starts the release `rustkube-server-single` binary exactly as shipped
(`server --single-node --fake-runtime --no-proxy --ephemeral`: the in-memory
container runtime, everything else real) and drives it with the pinned,
SHA-256-verified kubectl v1.37.3 (`tools/kubectl-skew-harness/versions.json`).
Every object is created, read, patched and deleted through kubectl; the gate
never writes to the API itself.

Exit criteria proven (graph.yaml `rk-controllers-storage`):

* discovery: `storage.k8s.io/v1` is served (`kubectl api-versions`,
  `kubectl api-resources --api-group=storage.k8s.io`);
* `immediate`: a matching `Immediate` PV + PVC bind on their own (PV binder):
  both `Bound`, `claimRef.uid` = the claim's UID, and the protection
  finalizers are added to both;
* `wffc`: a `WaitForFirstConsumer` claim stays `Pending` (no
  `volume.kubernetes.io/selected-node`, both candidate PVs `Available`)
  until a Pod consumes it; then the scheduler's `VolumeBinding` plugin binds
  it to the PV whose node affinity matches the node (never the smaller PV
  pinned to another node: its `claimRef` is written in PreBind, the PV
  binder completes the claim), and the Pod is scheduled onto that node;
* `pvc_protection`: deleting a claim an active Pod uses leaves it
  terminating with `kubernetes.io/pvc-protection`; deleting the Pod
  releases it, then the `Retain` PV goes `Released`;
* `pv_protection`: deleting a `Bound` PV leaves it terminating with
  `kubernetes.io/pv-protection` until its claim is gone;
* `volume_attachment`: a Pod scheduled with a claim bound to a CSI PV gets
  `VolumeAttachment` `csi-<sha256(handle+driver+node)>` (attacher, node and
  PV as upstream); once an external attacher (kubectl, here) marks it
  attached, `Node.status.volumesAttached` lists
  `kubernetes.io/csi/<driver>^<handle>`; deleting the Pod detaches: the
  attachment is deleted and the node no longer lists the volume.

    tools/controllers-storage/run.sh [--bin-dir target/release] [--work-dir DIR]
    tools/controllers-storage/run.sh --self-test

Prints `PASS` and writes `<work-dir>/report.json`; any failed check exits 1.
Checks never rely on `assert`, so `PYTHONOPTIMIZE=1` changes nothing.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any, Callable

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
SKEW_INSTALL = REPO / "tools" / "kubectl-skew-harness" / "skewharness" / "install.py"

KUBECTL_SLOT = "1.37"
KUBECTL_VERSION = "v1.37.3"
SERVER_BINARY = "rustkube-server-single"
NODE_NAME = "rk-storage-gate-node"
OTHER_NODE = "rk-storage-gate-elsewhere"
NAMESPACE = "rk-storage-gate"
CSI_DRIVER = "attach.csi.rustkube.test"
CSI_HANDLE = "rk-storage-gate-vol-1"
PAUSE_IMAGE = "registry.k8s.io/pause:3.10"

PVC_PROTECTION = "kubernetes.io/pvc-protection"
PV_PROTECTION = "kubernetes.io/pv-protection"
ANN_SELECTED_NODE = "volume.kubernetes.io/selected-node"
HOSTNAME_LABEL = "kubernetes.io/hostname"

STORAGE_RESOURCES = frozenset(
    {
        "csidrivers",
        "csinodes",
        "csistoragecapacities",
        "storageclasses",
        "volumeattachments",
        "volumeattributesclasses",
    }
)

DEFAULT_TIMEOUT_S = 90.0
PENDING_HOLD_S = 6.0


class GateError(Exception):
    """A failed gate check (never an `assert`: survives `PYTHONOPTIMIZE`)."""


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise GateError(msg)


def log(msg: str) -> None:
    print(f"[controllers-storage] {msg}", file=sys.stderr, flush=True)


# -- pure helpers (unit-tested by --self-test) --------------------------------


def volume_attachment_name(handle: str, driver: str, node: str) -> str:
    """Upstream CSI attacher `getAttachmentName`: `csi-` + hex SHA-256 of
    `volumeHandle + driverName + nodeName`."""
    return "csi-" + hashlib.sha256(f"{handle}{driver}{node}".encode()).hexdigest()


def csi_unique_volume_name(driver: str, handle: str) -> str:
    """`Node.status.volumesAttached[].name` of a CSI volume."""
    return f"kubernetes.io/csi/{driver}^{handle}"


def storage_class(name: str, binding_mode: str, provisioner: str = "kubernetes.io/no-provisioner") -> dict[str, Any]:
    return {
        "apiVersion": "storage.k8s.io/v1",
        "kind": "StorageClass",
        "metadata": {"name": name},
        "provisioner": provisioner,
        "reclaimPolicy": "Retain",
        "volumeBindingMode": binding_mode,
    }


def node_affinity(hostname: str) -> dict[str, Any]:
    return {
        "required": {
            "nodeSelectorTerms": [
                {"matchExpressions": [{"key": HOSTNAME_LABEL, "operator": "In", "values": [hostname]}]}
            ]
        }
    }


def local_pv(name: str, cls: str, size: str, path: str, hostname: str | None = None) -> dict[str, Any]:
    """A `Retain` PV; `hostname` pins it with required node affinity."""
    spec: dict[str, Any] = {
        "capacity": {"storage": size},
        "accessModes": ["ReadWriteOnce"],
        "persistentVolumeReclaimPolicy": "Retain",
        "storageClassName": cls,
        "hostPath": {"path": path, "type": "DirectoryOrCreate"},
    }
    if hostname is not None:
        spec["nodeAffinity"] = node_affinity(hostname)
    return {"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": name}, "spec": spec}


def csi_pv(name: str, cls: str, size: str, driver: str, handle: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "PersistentVolume",
        "metadata": {"name": name},
        "spec": {
            "capacity": {"storage": size},
            "accessModes": ["ReadWriteOnce"],
            "persistentVolumeReclaimPolicy": "Retain",
            "storageClassName": cls,
            "csi": {"driver": driver, "volumeHandle": handle},
        },
    }


def csi_driver(name: str) -> dict[str, Any]:
    return {
        "apiVersion": "storage.k8s.io/v1",
        "kind": "CSIDriver",
        "metadata": {"name": name},
        "spec": {"attachRequired": True, "podInfoOnMount": False},
    }


def pvc(name: str, cls: str, size: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {"name": name, "namespace": NAMESPACE},
        "spec": {
            "accessModes": ["ReadWriteOnce"],
            "storageClassName": cls,
            "resources": {"requests": {"storage": size}},
        },
    }


def pod(name: str, claim: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": NAMESPACE},
        "spec": {
            "terminationGracePeriodSeconds": 0,
            "containers": [
                {
                    "name": "c",
                    "image": PAUSE_IMAGE,
                    "volumeMounts": [{"name": "data", "mountPath": "/data"}],
                }
            ],
            "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": claim}}],
        },
    }


def as_list(*objs: dict[str, Any]) -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "List", "items": list(objs)}


def finalizers(obj: dict[str, Any] | None) -> list[str]:
    return list(((obj or {}).get("metadata") or {}).get("finalizers") or [])


def phase(obj: dict[str, Any] | None) -> str:
    return str(((obj or {}).get("status") or {}).get("phase") or "")


def annotations(obj: dict[str, Any] | None) -> dict[str, str]:
    return dict(((obj or {}).get("metadata") or {}).get("annotations") or {})


def is_terminating(obj: dict[str, Any] | None) -> bool:
    return bool(((obj or {}).get("metadata") or {}).get("deletionTimestamp"))


def volumes_attached(node: dict[str, Any] | None) -> list[str]:
    return [str(v.get("name")) for v in (((node or {}).get("status") or {}).get("volumesAttached") or [])]


def node_dropped_attached_volume(node: dict[str, Any] | None, unique: str) -> bool:
    """Requires a live Node GET (never passes when the Node disappeared)."""
    return node is not None and unique not in volumes_attached(node)


def wait_until(desc: str, timeout_s: float, fn: Callable[[], Any], interval_s: float = 0.25,
               clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> Any:
    """Polls `fn` until it returns a truthy value (returned); on timeout
    raises [`GateError`] naming `desc` and the last observation."""
    deadline = clock() + timeout_s
    last: Any = None
    while True:
        last = fn()
        if last:
            return last
        if clock() >= deadline:
            raise GateError(f"timed out after {timeout_s:.0f}s waiting for {desc} (last: {last!r})")
        sleep(interval_s)


def hold_for(desc: str, duration_s: float, fn: Callable[[], Any], interval_s: float = 0.25,
             clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> int:
    """Requires `fn` to stay truthy for `duration_s`; returns the number of
    observations. Raises [`GateError`] on the first falsy one."""
    deadline = clock() + duration_s
    n = 0
    while True:
        ok = fn()
        n += 1
        if not ok:
            raise GateError(f"{desc} stopped holding after {n} observation(s)")
        if clock() >= deadline:
            return n
        sleep(interval_s)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def server_argv(binary: pathlib.Path, data_dir: pathlib.Path, api_port: int, metrics_port: int) -> list[str]:
    return [
        str(binary), "server", "--single-node",
        "--data-dir", str(data_dir),
        "--bind-addr", f"127.0.0.1:{api_port}",
        "--advertise-host", "127.0.0.1",
        "--metrics-bind-addr", f"127.0.0.1:{metrics_port}",
        "--node-name", NODE_NAME,
        "--fake-runtime", "--no-proxy", "--ephemeral",
    ]  # fmt: skip


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# -- kubectl -------------------------------------------------------------------


class Kubectl:
    """The pinned kubectl against the server's admin kubeconfig; every call
    is recorded in `transcript`."""

    def __init__(self, binary: pathlib.Path, kubeconfig: pathlib.Path, cache_dir: pathlib.Path) -> None:
        self.binary = binary
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(cache_dir),
            "KUBECONFIG": str(kubeconfig),
            "KUBECACHEDIR": str(cache_dir / "kube-cache"),
        }
        self.transcript: list[dict[str, Any]] = []

    def run(self, *args: str, stdin: str | None = None, timeout_s: float = 60.0) -> subprocess.CompletedProcess[str]:
        cmd = [str(self.binary), *args]
        p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, env=self.env, timeout=timeout_s, check=False)
        self.transcript.append({"argv": ["kubectl", *args], "rc": p.returncode, "stderr": p.stderr[-2000:]})
        return p

    def ok(self, *args: str, stdin: str | None = None, timeout_s: float = 60.0) -> str:
        p = self.run(*args, stdin=stdin, timeout_s=timeout_s)
        check(p.returncode == 0, f"kubectl {' '.join(args)} failed (rc={p.returncode}): {p.stderr.strip()}")
        return p.stdout

    def create(self, *objs: dict[str, Any]) -> None:
        self.ok("create", "-f", "-", stdin=json.dumps(as_list(*objs)))

    def create_json(self, obj: dict[str, Any]) -> dict[str, Any]:
        return json.loads(self.ok("create", "-f", "-", "-o", "json", stdin=json.dumps(obj)))

    def get(self, kind: str, name: str, namespaced: bool = False) -> dict[str, Any] | None:
        """The object as JSON, `None` when it does not exist."""
        args = ["get", kind, name, "-o", "json"]
        if namespaced:
            args += ["-n", NAMESPACE]
        p = self.run(*args)
        if p.returncode != 0:
            check("NotFound" in p.stderr or "not found" in p.stderr, f"kubectl get {kind}/{name}: {p.stderr.strip()}")
            return None
        return json.loads(p.stdout)

    def delete(self, kind: str, name: str, namespaced: bool = False) -> None:
        """Issues the DELETE without waiting for finalizers."""
        args = ["delete", kind, name, "--wait=false"]
        if namespaced:
            args += ["-n", NAMESPACE]
        self.ok(*args)


# -- the server ----------------------------------------------------------------


class Server:
    def __init__(self, binary: pathlib.Path, work: pathlib.Path) -> None:
        self.binary = binary
        self.data_dir = work / "data"
        self.kubeconfig = self.data_dir / "admin.kubeconfig"
        self.log_path = work / "server.log"
        self.proc: subprocess.Popen[bytes] | None = None
        self.argv: list[str] = []

    def start(self) -> None:
        self.argv = server_argv(self.binary, self.data_dir, pick_free_port(), pick_free_port())
        log("starting " + " ".join(self.argv))
        with open(self.log_path, "wb") as fh:
            self.proc = subprocess.Popen(self.argv, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)

    def tail(self) -> str:
        try:
            return self.log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
        except OSError:
            return ""

    def alive(self) -> bool:
        if self.proc is None or self.proc.poll() is not None:
            raise GateError(f"{SERVER_BINARY} exited prematurely:\n{self.tail()}")
        return True

    def stop(self) -> int | None:
        """SIGTERM, then SIGKILL after 60 s; returns the exit code."""
        if self.proc is None:
            return None
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
                return None
        return self.proc.returncode


# -- scenarios -----------------------------------------------------------------


class Gate:
    def __init__(self, k: Kubectl, server: Server, timeout_s: float) -> None:
        self.k = k
        self.server = server
        self.timeout_s = timeout_s
        self.hostname = NODE_NAME

    def wait(self, desc: str, fn: Callable[[], Any]) -> Any:
        return wait_until(desc, self.timeout_s, lambda: self.server.alive() and fn())

    # discovery + node
    def discovery(self) -> dict[str, Any]:
        versions = self.k.ok("api-versions").split()
        check("storage.k8s.io/v1" in versions, f"storage.k8s.io/v1 not in kubectl api-versions: {versions}")
        names = {n.split(".", 1)[0] for n in self.k.ok("api-resources", "--api-group=storage.k8s.io", "-o", "name").split()}
        check(STORAGE_RESOURCES <= names, f"storage.k8s.io resources missing from discovery: {sorted(STORAGE_RESOURCES - names)}")
        node = self.wait(f"node/{NODE_NAME} Ready", self._node_ready)
        self.hostname = ((node.get("metadata") or {}).get("labels") or {}).get(HOSTNAME_LABEL) or ""
        check(bool(self.hostname), f"node/{NODE_NAME} has no {HOSTNAME_LABEL} label")
        self.k.ok("create", "namespace", NAMESPACE)
        self.wait(f"serviceaccount {NAMESPACE}/default", lambda: self.k.get("serviceaccount", "default", namespaced=True))
        return {"api_versions_storage": True, "resources": sorted(names), "node_hostname": self.hostname}

    def _node_ready(self) -> dict[str, Any] | None:
        node = self.k.get("node", NODE_NAME)
        conds = ((node or {}).get("status") or {}).get("conditions") or []
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)
        return node if ready else None

    def claim(self, name: str) -> dict[str, Any] | None:
        return self.k.get("pvc", name, namespaced=True)

    def volume(self, name: str) -> dict[str, Any] | None:
        return self.k.get("pv", name)

    def immediate(self) -> dict[str, Any]:
        self.k.create(storage_class("rk-gate-immediate", "Immediate"))
        created_pv = self.k.create_json(local_pv("rk-gate-pv-imm", "rk-gate-immediate", "1Gi", "/tmp/rk-gate-pv-imm"))
        created_pvc = self.k.create_json(pvc("rk-gate-pvc-imm", "rk-gate-immediate", "1Gi"))
        check(
            PV_PROTECTION in finalizers(created_pv),
            f"pv-protection missing from PV CREATE response: {finalizers(created_pv)!r}",
        )
        check(
            PVC_PROTECTION in finalizers(created_pvc),
            f"pvc-protection missing from PVC CREATE response: {finalizers(created_pvc)!r}",
        )
        c = self.wait("pvc rk-gate-pvc-imm Bound", lambda: (x := self.claim("rk-gate-pvc-imm")) and phase(x) == "Bound" and x)
        v = self.wait("pv rk-gate-pv-imm Bound", lambda: (x := self.volume("rk-gate-pv-imm")) and phase(x) == "Bound" and x)
        check(c["spec"].get("volumeName") == "rk-gate-pv-imm", f"claim bound to {c['spec'].get('volumeName')!r}")
        ref = v["spec"].get("claimRef") or {}
        check(
            (ref.get("namespace"), ref.get("name"), ref.get("uid")) == (NAMESPACE, "rk-gate-pvc-imm", c["metadata"]["uid"]),
            f"PV claimRef {ref!r} does not name the claim's UID {c['metadata']['uid']}",
        )
        check(PVC_PROTECTION in finalizers(c), f"pvc-protection dropped from rk-gate-pvc-imm: {finalizers(c)!r}")
        check(PV_PROTECTION in finalizers(v), f"pv-protection dropped from rk-gate-pv-imm: {finalizers(v)!r}")
        return {
            "pvc_phase": phase(c), "pv_phase": phase(v), "volume_name": c["spec"]["volumeName"],
            "claim_ref_uid_matches": True, "pvc_finalizers": finalizers(c), "pv_finalizers": finalizers(v),
            "pvc_create_finalizers": finalizers(created_pvc), "pv_create_finalizers": finalizers(created_pv),
            "pvc_capacity": (c.get("status") or {}).get("capacity"),
        }  # fmt: skip

    def wffc(self) -> dict[str, Any]:
        self.k.create(
            storage_class("rk-gate-wffc", "WaitForFirstConsumer"),
            # Smaller, so a binder ignoring node affinity would pick it.
            local_pv("rk-gate-pv-wffc-elsewhere", "rk-gate-wffc", "1Gi", "/tmp/rk-gate-wffc-elsewhere", OTHER_NODE),
            local_pv("rk-gate-pv-wffc-local", "rk-gate-wffc", "2Gi", "/tmp/rk-gate-wffc-local", self.hostname),
            pvc("rk-gate-pvc-wffc", "rk-gate-wffc", "1Gi"),
        )

        def still_pending() -> bool:
            c = self.claim("rk-gate-pvc-wffc")
            vols = [self.volume("rk-gate-pv-wffc-elsewhere"), self.volume("rk-gate-pv-wffc-local")]
            return (
                c is not None and phase(c) == "Pending" and not c["spec"].get("volumeName")
                and ANN_SELECTED_NODE not in annotations(c)
                and all(v is not None and phase(v) == "Available" and not v["spec"].get("claimRef") for v in vols)
            )  # fmt: skip

        self.wait("both WFFC PVs Available", lambda: all(phase(self.volume(n)) == "Available" for n in ("rk-gate-pv-wffc-elsewhere", "rk-gate-pv-wffc-local")))
        held = hold_for("WaitForFirstConsumer claim Pending without a consumer", PENDING_HOLD_S, still_pending)
        self.k.create(pod("rk-gate-wffc-consumer", "rk-gate-pvc-wffc"))
        c = self.wait("pvc rk-gate-pvc-wffc Bound after the consumer", lambda: (x := self.claim("rk-gate-pvc-wffc")) and phase(x) == "Bound" and x)
        check(c["spec"].get("volumeName") == "rk-gate-pv-wffc-local", f"WFFC claim bound to {c['spec'].get('volumeName')!r}, not the node-local PV")
        # Static binding: the scheduler's PreBind writes the PV `claimRef`
        # (upstream never sets `selected-node` unless it provisions).
        check(ANN_SELECTED_NODE not in annotations(c), f"static WFFC binding set selected-node {annotations(c).get(ANN_SELECTED_NODE)!r}")
        p = self.wait("consumer pod scheduled", lambda: (x := self.k.get("pod", "rk-gate-wffc-consumer", namespaced=True)) and x["spec"].get("nodeName") and x)
        check(p["spec"]["nodeName"] == NODE_NAME, f"consumer scheduled to {p['spec']['nodeName']!r}")
        local = self.wait("pv rk-gate-pv-wffc-local Bound", lambda: (x := self.volume("rk-gate-pv-wffc-local")) and phase(x) == "Bound" and x)
        check(((local["spec"].get("claimRef") or {}).get("uid")) == c["metadata"]["uid"], "node-local PV claimRef UID mismatch")
        other = self.volume("rk-gate-pv-wffc-elsewhere")
        check(phase(other) == "Available" and not (other or {}).get("spec", {}).get("claimRef"), f"other-node PV touched: {phase(other)}")
        # Not `Running`: the kubelet mounts only CSI PVs (local PVs are
        # rk-csi-local's), so the consumer stays `ContainerCreating`.
        return {
            "pending_observations_without_consumer": held, "bound_volume": c["spec"]["volumeName"],
            "pod_node": p["spec"]["nodeName"], "other_node_pv_phase": phase(other),
        }  # fmt: skip

    def pvc_protection(self) -> dict[str, Any]:
        self.k.create(pod("rk-gate-imm-consumer", "rk-gate-pvc-imm"))
        # A scheduled, non-terminal pod uses the claim (upstream `podUsesPVC`).
        self.wait("imm consumer scheduled", lambda: (self.k.get("pod", "rk-gate-imm-consumer", namespaced=True) or {}).get("spec", {}).get("nodeName") == NODE_NAME)
        self.k.delete("pvc", "rk-gate-pvc-imm", namespaced=True)
        self.wait("pvc rk-gate-pvc-imm terminating", lambda: is_terminating(self.claim("rk-gate-pvc-imm")))

        def held() -> bool:
            c = self.claim("rk-gate-pvc-imm")
            return c is not None and is_terminating(c) and PVC_PROTECTION in finalizers(c)

        n = hold_for("terminating PVC held by pvc-protection while the pod uses it", PENDING_HOLD_S, held)
        self.k.ok("delete", "pod", "rk-gate-imm-consumer", "-n", NAMESPACE, "--wait=true", "--timeout=60s")
        self.wait("pvc rk-gate-pvc-imm gone after the pod", lambda: self.claim("rk-gate-pvc-imm") is None)
        v = self.wait("pv rk-gate-pv-imm Released", lambda: (x := self.volume("rk-gate-pv-imm")) and phase(x) == "Released" and x)
        self.k.delete("pv", "rk-gate-pv-imm")
        self.wait("Released pv rk-gate-pv-imm deleted (pv-protection releases it)", lambda: self.volume("rk-gate-pv-imm") is None)
        return {"held_observations": n, "released_pv_phase": phase(v), "released_pv_deleted": True}

    def pv_protection(self) -> dict[str, Any]:
        self.k.delete("pv", "rk-gate-pv-wffc-local")
        self.wait("pv rk-gate-pv-wffc-local terminating", lambda: is_terminating(self.volume("rk-gate-pv-wffc-local")))

        def held() -> bool:
            v = self.volume("rk-gate-pv-wffc-local")
            return v is not None and is_terminating(v) and PV_PROTECTION in finalizers(v) and phase(v) == "Bound"

        n = hold_for("terminating Bound PV held by pv-protection", PENDING_HOLD_S, held)
        self.k.ok("delete", "pod", "rk-gate-wffc-consumer", "-n", NAMESPACE, "--wait=true", "--timeout=60s")
        self.k.delete("pvc", "rk-gate-pvc-wffc", namespaced=True)
        self.wait("pvc rk-gate-pvc-wffc gone", lambda: self.claim("rk-gate-pvc-wffc") is None)
        self.wait("pv rk-gate-pv-wffc-local deleted once released", lambda: self.volume("rk-gate-pv-wffc-local") is None)
        return {"held_observations": n, "deleted_after_claim_gone": True}

    def volume_attachment(self) -> dict[str, Any]:
        va_name = volume_attachment_name(CSI_HANDLE, CSI_DRIVER, NODE_NAME)
        unique = csi_unique_volume_name(CSI_DRIVER, CSI_HANDLE)
        self.k.create(
            csi_driver(CSI_DRIVER),
            storage_class("rk-gate-csi", "Immediate", provisioner=CSI_DRIVER),
            csi_pv("rk-gate-pv-csi", "rk-gate-csi", "1Gi", CSI_DRIVER, CSI_HANDLE),
            pvc("rk-gate-pvc-csi", "rk-gate-csi", "1Gi"),
        )
        self.wait("pvc rk-gate-pvc-csi Bound", lambda: phase(self.claim("rk-gate-pvc-csi")) == "Bound")
        check(self.k.get("volumeattachment", va_name) is None, "VolumeAttachment exists before any pod uses the volume")
        self.k.create(pod("rk-gate-csi-consumer", "rk-gate-pvc-csi"))
        va = self.wait(f"volumeattachment {va_name}", lambda: self.k.get("volumeattachment", va_name))
        spec = va.get("spec") or {}
        check(spec.get("attacher") == CSI_DRIVER, f"attacher {spec.get('attacher')!r}")
        check(spec.get("nodeName") == NODE_NAME, f"nodeName {spec.get('nodeName')!r}")
        check((spec.get("source") or {}).get("persistentVolumeName") == "rk-gate-pv-csi", f"source {spec.get('source')!r}")
        check(not (va.get("status") or {}).get("attached"), "attachment marked attached before the attacher did")
        listed = self.k.ok("get", "volumeattachments", "-o", "name").split()
        check(f"volumeattachment.storage.k8s.io/{va_name}" in listed, f"kubectl get volumeattachments: {listed}")
        # The external attacher's step: mark it attached through /status.
        self.k.ok("patch", "volumeattachment", va_name, "--subresource=status", "--type=merge", "-p", '{"status":{"attached":true}}')
        node = self.wait(f"node volumesAttached lists {unique}", lambda: (x := self.k.get("node", NODE_NAME)) and unique in volumes_attached(x) and x)
        self.k.ok("delete", "pod", "rk-gate-csi-consumer", "-n", NAMESPACE, "--wait=true", "--timeout=60s")
        self.wait(f"volumeattachment {va_name} deleted (detach)", lambda: self.k.get("volumeattachment", va_name) is None)
        self.wait(
            f"node volumesAttached drops {unique}",
            lambda: node_dropped_attached_volume(self.k.get("node", NODE_NAME), unique),
        )
        return {
            "volume_attachment": va_name, "attacher": spec.get("attacher"), "node": spec.get("nodeName"),
            "persistent_volume": (spec.get("source") or {}).get("persistentVolumeName"),
            "volumes_attached_while_attached": volumes_attached(node), "detached_after_pod_deleted": True,
        }  # fmt: skip


def load_skew_install() -> Any:
    """Import the skew harness installer by path; `@dataclass` needs it registered in `sys.modules`."""
    name = "rk_gate_skew_install"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, SKEW_INSTALL)
    check(spec is not None and spec.loader is not None, f"cannot load {SKEW_INSTALL}")
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


def resolve_kubectl(explicit: str | None) -> pathlib.Path:
    if explicit:
        return pathlib.Path(explicit).resolve()
    mod = load_skew_install()
    return pathlib.Path(mod.resolve(mod.default_cache_dir(), "kubectl", KUBECTL_SLOT))


def run_gate(args: argparse.Namespace) -> int:
    binary = (pathlib.Path(args.bin_dir) / SERVER_BINARY).resolve()
    check(binary.is_file(), f"missing release binary {binary}")
    kubectl = resolve_kubectl(args.kubectl)
    work = pathlib.Path(args.work_dir).resolve() if args.work_dir else pathlib.Path(tempfile.mkdtemp(prefix="rk-controllers-storage-"))
    work.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "gate": "rk-controllers-storage",
        "server_binary": str(binary),
        "server_binary_sha256": sha256_file(binary),
        "kubectl": str(kubectl),
        "scenarios": {},
        "result": "FAIL",
    }
    server = Server(binary, work)
    k = Kubectl(kubectl, server.kubeconfig, work)
    version = json.loads(k.ok("version", "--client", "-o", "json"))
    client_version = (version.get("clientVersion") or {}).get("gitVersion")
    check(client_version == KUBECTL_VERSION, f"kubectl client {client_version!r} is not the pinned {KUBECTL_VERSION}")
    report["kubectl_version"] = client_version
    rc = 1
    prev_handlers: dict[int, Any] = {}

    def _on_signal(signum: int, _frame: Any) -> None:
        raise GateError(f"interrupted by signal {signum}")

    for sig in (signal.SIGINT, signal.SIGTERM):
        prev_handlers[sig] = signal.getsignal(sig)
        signal.signal(sig, _on_signal)
    try:
        server.start()
        report["server_argv"] = server.argv[1:]
        wait_until("admin.kubeconfig", 60.0, lambda: server.alive() and server.kubeconfig.is_file() and server.kubeconfig.stat().st_size > 0)
        wait_until("/readyz", 60.0, lambda: server.alive() and k.run("get", "--raw", "/readyz", timeout_s=10).returncode == 0)
        server_version = json.loads(k.ok("version", "-o", "json")).get("serverVersion") or {}
        report["server_version"] = server_version.get("gitVersion")
        gate = Gate(k, server, args.timeout)
        for name, step in (
            ("discovery", gate.discovery),
            ("immediate", gate.immediate),
            ("wffc", gate.wffc),
            ("pvc_protection", gate.pvc_protection),
            ("pv_protection", gate.pv_protection),
            ("volume_attachment", gate.volume_attachment),
        ):
            log(f"scenario {name} ...")
            report["scenarios"][name] = step()
            log(f"scenario {name}: ok")
        report["result"] = "PASS"
        rc = 0
    except GateError as e:
        report["error"] = str(e)
        log(f"FAIL: {e}")
        log("server log tail:\n" + server.tail())
    finally:
        for sig, prev in prev_handlers.items():
            signal.signal(sig, prev)
        exit_code = server.stop()
        report["server_exit_code"] = exit_code
        if rc == 0 and exit_code != 0:
            report["result"] = "FAIL"
            report["error"] = f"{SERVER_BINARY} did not exit cleanly on SIGTERM (rc={exit_code})"
            log(report["error"])
            rc = 1
        report["kubectl_calls"] = len(k.transcript)
        (work / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (work / "kubectl-transcript.json").write_text(json.dumps(k.transcript, indent=2) + "\n", encoding="utf-8")
    log(f"report: {work / 'report.json'}")
    print(report["result"])
    return rc


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bin-dir", default=os.environ.get("RK_CONTROLLERS_STORAGE_BIN_DIR", str(REPO / "target" / "release")),
                   help=f"directory holding the release {SERVER_BINARY} (default: target/release)")
    p.add_argument("--kubectl", default=os.environ.get("RK_CONTROLLERS_STORAGE_KUBECTL"),
                   help=f"kubectl binary (default: the pinned {KUBECTL_VERSION}, downloaded and SHA-256 verified)")
    p.add_argument("--work-dir", help="run directory (server data, log, report.json); default: a fresh temp dir")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="per-wait timeout in seconds")
    p.add_argument("--self-test", action="store_true", help="run the gate's own unit tests and exit")
    return p.parse_args(argv)


# -- self-test -----------------------------------------------------------------


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.now += s


class SelfTest(unittest.TestCase):
    def test_check_raises_even_when_optimized(self) -> None:
        with self.assertRaises(GateError):
            check(False, "boom")
        check(True, "fine")

    def test_volume_attachment_name_matches_upstream_formula(self) -> None:
        name = volume_attachment_name("h", "d", "n")
        self.assertEqual(name, "csi-" + hashlib.sha256(b"hdn").hexdigest())
        self.assertEqual(len(name), 4 + 64)
        self.assertNotEqual(name, volume_attachment_name("h", "d", "m"))
        self.assertEqual(csi_unique_volume_name("drv", "vol"), "kubernetes.io/csi/drv^vol")

    def test_manifests(self) -> None:
        sc = storage_class("s", "WaitForFirstConsumer")
        self.assertEqual(sc["volumeBindingMode"], "WaitForFirstConsumer")
        self.assertEqual(sc["apiVersion"], "storage.k8s.io/v1")
        pv = local_pv("p", "s", "2Gi", "/x", "node-a")
        term = pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"][0]["matchExpressions"][0]
        self.assertEqual((term["key"], term["operator"], term["values"]), (HOSTNAME_LABEL, "In", ["node-a"]))
        self.assertNotIn("nodeAffinity", local_pv("p", "s", "1Gi", "/x")["spec"])
        c = csi_pv("p", "s", "1Gi", "drv", "h")
        self.assertEqual(c["spec"]["csi"], {"driver": "drv", "volumeHandle": "h"})
        self.assertTrue(csi_driver("drv")["spec"]["attachRequired"])
        claim = pvc("c", "s", "1Gi")
        self.assertEqual(claim["metadata"]["namespace"], NAMESPACE)
        self.assertEqual(claim["spec"]["resources"]["requests"]["storage"], "1Gi")
        po = pod("p", "c")
        self.assertEqual(po["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"], "c")
        self.assertEqual(as_list(sc, pv)["items"], [sc, pv])

    def test_accessors(self) -> None:
        obj = {"metadata": {"finalizers": [PVC_PROTECTION], "annotations": {ANN_SELECTED_NODE: "n"}, "deletionTimestamp": "t"},
               "status": {"phase": "Bound", "volumesAttached": [{"name": "a", "devicePath": ""}]}}
        self.assertEqual(finalizers(obj), [PVC_PROTECTION])
        self.assertEqual(phase(obj), "Bound")
        self.assertEqual(annotations(obj)[ANN_SELECTED_NODE], "n")
        self.assertTrue(is_terminating(obj))
        self.assertEqual(volumes_attached(obj), ["a"])
        self.assertFalse(node_dropped_attached_volume(None, "a"))
        self.assertFalse(node_dropped_attached_volume(obj, "a"))
        self.assertTrue(node_dropped_attached_volume(obj, "b"))
        for empty in (None, {}):
            self.assertEqual((finalizers(empty), phase(empty), annotations(empty), is_terminating(empty), volumes_attached(empty)),
                             ([], "", {}, False, []))

    def test_wait_until_returns_value_and_times_out(self) -> None:
        clock = FakeClock()
        seq = iter([None, 0, "ok"])
        self.assertEqual(wait_until("x", 10, lambda: next(seq), clock=clock, sleep=clock.sleep), "ok")
        clock = FakeClock()
        with self.assertRaisesRegex(GateError, "waiting for never"):
            wait_until("never", 2, lambda: False, clock=clock, sleep=clock.sleep)
        self.assertGreaterEqual(clock.now, 2)

    def test_hold_for_requires_every_observation(self) -> None:
        clock = FakeClock()
        self.assertGreaterEqual(hold_for("x", 1, lambda: True, clock=clock, sleep=clock.sleep), 4)
        clock = FakeClock()
        seq = iter([True, True, False])
        with self.assertRaisesRegex(GateError, "after 3 observation"):
            hold_for("x", 10, lambda: next(seq), clock=clock, sleep=clock.sleep)

    def test_server_argv_is_the_shipped_unprivileged_mode(self) -> None:
        argv = server_argv(pathlib.Path("/b/rustkube-server-single"), pathlib.Path("/d"), 1, 2)
        self.assertEqual(argv[:3], ["/b/rustkube-server-single", "server", "--single-node"])
        for flag in ("--fake-runtime", "--no-proxy", "--ephemeral"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--node-name") + 1], NODE_NAME)
        self.assertEqual(argv[argv.index("--bind-addr") + 1], "127.0.0.1:1")
        self.assertNotIn("--no-controllers", argv)

    def test_kubectl_get_maps_not_found_and_rejects_other_errors(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            fake = pathlib.Path(d) / "kubectl"
            fake.write_text(
                "#!/bin/sh\n"
                'case "$3" in\n'
                '  missing) echo \'Error from server (NotFound): pvc "missing" not found\' >&2; exit 1;;\n'
                "  broken) echo 'Unable to connect to the server' >&2; exit 1;;\n"
                '  *) echo \'{"kind":"PersistentVolumeClaim","metadata":{"name":"x"}}\';;\n'
                "esac\n",
                encoding="utf-8",
            )
            fake.chmod(0o755)
            k = Kubectl(fake, pathlib.Path(d) / "kc", pathlib.Path(d))
            self.assertIsNone(k.get("pvc", "missing", namespaced=True))
            self.assertEqual(k.get("pvc", "x", namespaced=True)["metadata"]["name"], "x")
            with self.assertRaisesRegex(GateError, "Unable to connect"):
                k.get("pvc", "broken")
            self.assertEqual(k.transcript[0]["argv"][:3], ["kubectl", "get", "pvc"])
            self.assertIn("-n", k.transcript[0]["argv"])

    def test_skew_installer_loads_with_dataclasses(self) -> None:
        mod = load_skew_install()
        check(callable(mod.resolve) and callable(mod.default_cache_dir), "skew installer API missing")
        check(load_skew_install() is mod, "skew installer must be imported once")

    def test_parse_args_defaults(self) -> None:
        a = parse_args([])
        self.assertTrue(a.bin_dir.endswith("release") or "RK_CONTROLLERS_STORAGE_BIN_DIR" in os.environ)
        self.assertFalse(a.self_test)
        self.assertEqual(a.timeout, DEFAULT_TIMEOUT_S)
        self.assertTrue(parse_args(["--self-test"]).self_test)


def self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.self_test:
        return self_test()
    try:
        return run_gate(args)
    except GateError as e:
        log(f"FAIL: {e}")
        print("FAIL")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
