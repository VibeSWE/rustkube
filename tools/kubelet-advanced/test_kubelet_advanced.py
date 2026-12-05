#!/usr/bin/env python3
"""Shipped-server gate of the Phase-3 build-graph node `rk-kubelet-advanced`.

Drives ONE release `rustkube-server-single` binary with a real, unmodified
`kubectl` v1.37 and checks, through the API only (plus the pod cgroups in
`real` mode):

  * discovery   `pods/resize` and `pods/ephemeralcontainers` are served;
  * sidecars    native sidecars start in order before the main container and
                are terminated AFTER it, in reverse order;
  * resize      `kubectl patch --subresource resize` changes a running
                container's resources without restarting it; a resize that
                does not fit is `Deferred`; invalid resizes are rejected;
  * ephemeral   `kubectl debug` adds an ephemeral container that runs in the
                pod, is reported and can be exec'ed into;
  * userns      `hostUsers: false` is validated and fails closed;
  * admission   a pod that does not fit node allocatable is rejected;
  * eviction    under memory pressure the node reports `MemoryPressure`, is
                tainted, rejects BestEffort pods, and evicts one pod per
                interval: BestEffort, then Burstable over its request, then
                Guaranteed.

Modes:

  fake  `--fake-runtime` (no root, no cgroups): the kubelet state machines,
        the API server and kubectl are real, containers are not. Every check
        that needs a real container is reported `skipped (<reason>)`, never
        `passed`.
  real  `--spawn-runtime` as root on cgroup v2 (see run.sh): real containers.

The JSON report lists every check as `passed`, `failed` or `skipped` with a
reason. Exit status 0 only if nothing failed.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import pathlib
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable

NODE = "rk-adv-node"
NS = "default"
TOLERATION = {
    "key": "node.kubernetes.io/memory-pressure",
    "operator": "Exists",
    "effect": "NoSchedule",
}
FAKE_USAGE = "fake.rustkube.io/memory-working-set"


class CheckFailed(RuntimeError):
    pass


class Skip(RuntimeError):
    pass


def log(msg: str) -> None:
    print(f"[kubelet-advanced] {msg}", file=sys.stderr, flush=True)


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise CheckFailed(msg)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait(desc: str, timeout: float, fn: Callable[[], Any], interval: float = 0.25) -> Any:
    deadline = time.monotonic() + timeout
    last: Any = None
    while True:
        try:
            last = fn()
        except (subprocess.CalledProcessError, json.JSONDecodeError, KeyError, IndexError) as e:
            last = e
        else:
            if last:
                return last
        if time.monotonic() >= deadline:
            raise CheckFailed(f"timed out after {timeout:.0f}s waiting for {desc} (last: {last!r})")
        time.sleep(interval)


def ts(s: str) -> float:
    return time.mktime(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))


class Cluster:
    """One `rustkube-server-single server --single-node` process."""

    def __init__(self, args: argparse.Namespace, work: pathlib.Path, tag: str, extra: list[str]):
        self.args = args
        self.mode: str = args.mode
        self.kubectl: str = args.kubectl
        self.data = work / f"data-{tag}"
        self.log_path = work / f"server-{tag}.log"
        self.kubeconfig = self.data / "admin.kubeconfig"
        self.proc: subprocess.Popen[bytes] | None = None
        cmd = [
            str(pathlib.Path(args.bin_dir) / "rustkube-server-single"),
            "server",
            "--single-node",
            "--data-dir",
            str(self.data),
            "--bind-addr",
            f"127.0.0.1:{free_port()}",
            "--metrics-bind-addr",
            f"127.0.0.1:{free_port()}",
            "--node-name",
            NODE,
            "--wal-fdatasync",
        ]
        fstype = subprocess.run(
            ["stat", "-fc", "%T", str(work)], capture_output=True, text=True, check=False
        ).stdout.strip()
        if fstype in ("tmpfs", "ramfs"):
            cmd.append("--allow-volatile-wal")
        if self.mode == "fake":
            cmd += ["--fake-runtime", "--no-proxy"]
        else:
            run_dir = pathlib.Path(args.run_dir) / tag
            run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            cmd += [
                "--spawn-runtime",
                "--pod-cidr",
                "10.244.0.0/16",
                "--runtime-socket",
                str(run_dir / "rt.sock"),
                "--runtime-bin-dir",
                args.bin_dir,
                "--rt-cgroup-parent",
                args.cgroup_parent,
                "--cni-conf-dir",
                args.cni_conf_dir,
                "--cni-bin-dir",
                args.cni_bin_dir,
                "--insecure-registry",
                args.registry,
            ]
        self.cmd = cmd + extra

    def start(self) -> None:
        log("starting: " + " ".join(self.cmd))
        with open(self.log_path, "wb") as out:
            self.proc = subprocess.Popen(self.cmd, stdout=out, stderr=subprocess.STDOUT)

        def ready() -> bool:
            check(self.proc is not None and self.proc.poll() is None, "server exited during startup")
            if not self.kubeconfig.exists():
                return False
            r = self.kc("get", "--raw", "/readyz", check=False, timeout=10)
            return r.returncode == 0

        wait("/readyz", 120, ready)
        wait(
            "node Ready",
            120,
            lambda: self.node_condition("Ready") == "True",
        )
        log(f"server ready: {self.kc('version', '-o', 'json', check=False).stdout[:0]}ok")

    def stop(self) -> int | None:
        if self.proc is None:
            return None
        self.proc.send_signal(signal.SIGTERM)
        try:
            rc = self.proc.wait(timeout=90)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait()
        self.proc = None
        return rc

    def tail(self, n: int = 60) -> str:
        try:
            return "\n".join(self.log_path.read_text(errors="replace").splitlines()[-n:])
        except OSError:
            return ""

    # -- kubectl ---------------------------------------------------------

    def kc(
        self, *argv: str, stdin: str | None = None, check: bool = True, timeout: float = 60
    ) -> subprocess.CompletedProcess[str]:
        cmd = [self.kubectl, f"--kubeconfig={self.kubeconfig}", "--request-timeout=30s", *argv]
        r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout, check=False)
        if check and r.returncode != 0:
            raise CheckFailed(f"kubectl {' '.join(argv)} failed ({r.returncode}): {r.stderr.strip()}")
        return r

    def get(self, kind: str, name: str) -> dict[str, Any]:
        return json.loads(self.kc("get", kind, name, "-n", NS, "-o", "json").stdout)

    def pod(self, name: str) -> dict[str, Any]:
        return self.get("pod", name)

    def apply(self, obj: dict[str, Any]) -> None:
        self.kc("apply", "-f", "-", stdin=json.dumps(obj))

    def apply_rejected(self, obj: dict[str, Any]) -> str:
        r = self.kc("apply", "-f", "-", stdin=json.dumps(obj), check=False)
        check(r.returncode != 0, f"{obj['metadata']['name']}: the API server accepted an invalid pod")
        return r.stderr.strip()

    def node_condition(self, ty: str) -> str | None:
        node = json.loads(self.kc("get", "node", NODE, "-o", "json", check=False).stdout or "{}")
        for c in node.get("status", {}).get("conditions", []):
            if c["type"] == ty:
                return c["status"]
        return None

    def events(self, reason: str) -> list[dict[str, Any]]:
        out = self.kc("get", "events", "-A", "--field-selector", f"reason={reason}", "-o", "json").stdout
        return json.loads(out)["items"]

    def wait_event(self, reason: str, needle: str, timeout: float = 30) -> dict[str, Any]:
        def find() -> Any:
            for e in self.events(reason):
                if needle in e.get("message", "") or needle in e.get("note", ""):
                    return e
            return None

        return wait(f"event {reason} containing {needle!r}", timeout, find)

    # -- pods ------------------------------------------------------------

    def container(self, name: str, script: str = "", **extra: Any) -> dict[str, Any]:
        """A container that runs until SIGTERM (then runs `script`, if any)."""
        c: dict[str, Any] = {"name": name, "image": self.args.image, "imagePullPolicy": "IfNotPresent"}
        on_term = f"{script}; exit 0" if script else "exit 0"
        c["command"] = [
            "/bin/busybox",
            "sh",
            "-c",
            f"trap '{on_term}' TERM; /bin/busybox sleep 100000 & wait",
        ]
        c.update(extra)
        return c

    def pod_manifest(self, name: str, containers: list[dict[str, Any]], **spec: Any) -> dict[str, Any]:
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": NS},
            "spec": {
                "automountServiceAccountToken": False,
                "terminationGracePeriodSeconds": 30,
                "containers": containers,
                **spec,
            },
        }

    def wait_ready(self, name: str, timeout: float = 120) -> dict[str, Any]:
        def ready() -> Any:
            p = self.pod(name)
            conds = {c["type"]: c["status"] for c in p.get("status", {}).get("conditions", [])}
            return p if conds.get("Ready") == "True" else None

        return wait(f"pod {name} Ready", timeout, ready)

    def delete_and_wait(self, name: str, timeout: float = 120) -> None:
        self.kc("delete", "pod", name, "-n", NS, "--wait=false", check=False)
        wait(
            f"pod {name} gone",
            timeout,
            lambda: self.kc("get", "pod", name, "-n", NS, check=False).returncode != 0,
        )


def status_of(pod: dict[str, Any], name: str, field: str = "containerStatuses") -> dict[str, Any]:
    for s in pod.get("status", {}).get(field, []):
        if s["name"] == name:
            return s
    raise KeyError(name)


def condition(pod: dict[str, Any], ty: str) -> dict[str, Any] | None:
    for c in pod.get("status", {}).get("conditions", []):
        if c["type"] == ty:
            return c
    return None


def res(cpu: str, mem: str) -> dict[str, Any]:
    r = {"cpu": cpu, "memory": mem}
    return {"requests": dict(r), "limits": dict(r)}


# ---------------------------------------------------------------------------
# Checks. Each returns a detail dict, raises CheckFailed, or raises Skip.
# ---------------------------------------------------------------------------


def check_discovery(c: Cluster) -> dict[str, Any]:
    doc = json.loads(c.kc("get", "--raw", "/api/v1").stdout)
    found = {}
    for r in doc["resources"]:
        if r["name"] in ("pods/resize", "pods/ephemeralcontainers"):
            check(sorted(r["verbs"]) == ["get", "patch", "update"], f"{r['name']} verbs {r['verbs']}")
            check(r["kind"] == "Pod" and r["namespaced"], f"{r['name']}: {r}")
            found[r["name"]] = sorted(r["verbs"])
    check(len(found) == 2, f"subresources missing from discovery: {found}")
    return found


def check_sidecars(c: Cluster, strict: dict[str, Any]) -> dict[str, Any]:
    name = "sidecar-order"
    sidecar = lambda n, script="": c.container(n, script, restartPolicy="Always")  # noqa: E731
    pod = c.pod_manifest(
        name,
        [c.container("main", "/bin/busybox sleep 3")],
        initContainers=[sidecar("s1"), sidecar("s2", "/bin/busybox sleep 2")],
    )
    pod["metadata"]["finalizers"] = ["gate.rustkube.io/hold"]
    c.apply(pod)
    p = c.wait_ready(name)
    s1, s2 = (status_of(p, n, "initContainerStatuses") for n in ("s1", "s2"))
    main = status_of(p, "main")
    for s in (s1, s2):
        check(s.get("started") is True and s["ready"] is True, f"sidecar not started/ready: {s}")
    start = [ts(s["state"]["running"]["startedAt"]) for s in (s1, s2, main)]
    check(start == sorted(start), f"start order s1, s2, main violated: {start}")
    table = c.kc("get", "pod", name, "-n", NS, "--no-headers").stdout.split()
    check(table[1] == "3/3", f"kubectl READY column: {table}")

    c.kc("delete", "pod", name, "-n", NS, "--wait=false")

    def all_terminated() -> Any:
        p = c.pod(name)
        sts = [status_of(p, n, "initContainerStatuses") for n in ("s1", "s2")] + [status_of(p, "main")]
        return p if all("terminated" in s["state"] for s in sts) else None

    p = wait("every container terminated (pod held by a finalizer)", 90, all_terminated)
    fin = {
        n: ts(status_of(p, n, f)["state"]["terminated"]["finishedAt"])
        for n, f in (("s1", "initContainerStatuses"), ("s2", "initContainerStatuses"), ("main", "containerStatuses"))
    }
    check(fin["main"] <= fin["s2"] <= fin["s1"], f"termination order main, s2, s1 violated: {fin}")
    detail: dict[str, Any] = {
        "ready_column": table[1],
        "finished_after_main_s": {"s2": fin["s2"] - fin["main"], "s1": fin["s1"] - fin["main"]},
    }
    if c.mode == "real":
        # main needs 3 s to exit, s2 2 s: a sidecar signalled together with
        # the main container would be gone BEFORE it.
        check(fin["s2"] - fin["main"] >= 1, f"s2 was not stopped after main exited: {fin}")
        strict["status"] = "passed"
    c.kc("patch", "pod", name, "-n", NS, "--type=json", "-p", '[{"op":"remove","path":"/metadata/finalizers"}]')
    wait("pod gone", 60, lambda: c.kc("get", "pod", name, "-n", NS, check=False).returncode != 0)
    return detail


def resize_patch(cpu: str, mem: str) -> str:
    return json.dumps({"spec": {"containers": [{"name": "app", "resources": res(cpu, mem)}]}})


def cgroup_file(c: Cluster, uid: str, name: str) -> str:
    hits = glob.glob(f"{c.args.cgroup_parent}/*/pod-{uid}/ctr-*/{name}")
    check(len(hits) == 1, f"expected one container leaf {name} for pod {uid}: {hits}")
    return pathlib.Path(hits[0]).read_text().strip()


def check_resize(c: Cluster, cgroup: dict[str, Any]) -> dict[str, Any]:
    name = "resize"
    c.apply(c.pod_manifest(name, [c.container("app", resources=res("100m", "64Mi"))]))
    before = c.wait_ready(name)
    st0 = status_of(before, "app")
    check(st0.get("resources", {}).get("limits") == {"cpu": "100m", "memory": "64Mi"}, f"status resources: {st0}")
    check(st0.get("allocatedResources") == {"cpu": "100m", "memory": "64Mi"}, f"allocatedResources: {st0}")

    c.kc("patch", "pod", name, "-n", NS, "--subresource", "resize", "--patch", resize_patch("200m", "128Mi"))

    def actuated() -> Any:
        p = c.pod(name)
        lim = status_of(p, "app").get("resources", {}).get("limits")
        return p if lim == {"cpu": "200m", "memory": "128Mi"} else None

    after = wait("resized resources in status", 60, actuated)
    st1 = status_of(after, "app")
    check(st1["restartCount"] == 0, f"container restarted: {st1}")
    check(st1["containerID"] == st0["containerID"], "container was recreated")
    check(st1["state"]["running"]["startedAt"] == st0["state"]["running"]["startedAt"], "container restarted")
    check(after["status"]["qosClass"] == "Guaranteed", "QoS changed")
    wait(
        "resize conditions cleared",
        30,
        lambda: not [x for x in c.pod(name)["status"]["conditions"] if x["type"].startswith("PodResize")],
    )
    check(after["status"].get("observedGeneration", 0) >= 2, f"observedGeneration: {after['status']}")
    c.wait_event("ResizeStarted", "Pod resize started")
    c.wait_event("ResizeCompleted", "Pod resize completed")
    detail: dict[str, Any] = {"limits": st1["resources"]["limits"], "restartCount": st1["restartCount"]}
    if c.mode == "real":
        uid = after["metadata"]["uid"]
        mem, cpu = cgroup_file(c, uid, "memory.max"), cgroup_file(c, uid, "cpu.max")
        check(mem == str(128 << 20), f"memory.max = {mem}")
        check(cpu == "20000 100000", f"cpu.max = {cpu}")
        cgroup.update(status="passed", detail={"memory.max": mem, "cpu.max": cpu})

    # A resize that does not fit the node (2 CPUs) is Deferred, not applied.
    c.kc("patch", "pod", name, "-n", NS, "--subresource", "resize", "--patch", resize_patch("3", "128Mi"))
    pending = wait("PodResizePending", 60, lambda: condition(c.pod(name), "PodResizePending"))
    check(pending["reason"] == "Deferred", f"pending: {pending}")
    check("Node didn't have enough resource: cpu" in pending["message"], f"pending: {pending}")
    st2 = status_of(c.pod(name), "app")
    check(st2["resources"]["limits"]["cpu"] == "200m" and st2["restartCount"] == 0, f"deferred resize: {st2}")
    detail["deferred"] = pending["message"]
    c.kc("patch", "pod", name, "-n", NS, "--subresource", "resize", "--patch", resize_patch("200m", "128Mi"))
    wait("pending cleared", 60, lambda: condition(c.pod(name), "PodResizePending") is None)

    # Validation (upstream ValidatePodResize): the QoS class may not change.
    qos = json.dumps({"spec": {"containers": [{"name": "app", "resources": {"limits": None}}]}})
    r = c.kc("patch", "pod", name, "-n", NS, "--subresource", "resize", "--patch", qos, check=False)
    check(r.returncode != 0, "a resize that changes the QoS class was accepted")
    check("QOS" in r.stderr or "QoS" in r.stderr, r.stderr)
    detail["rejected"] = {"qos-change": r.stderr.strip()[:300]}
    # Upstream `dropNonResizeUpdates`: anything but resources / resizePolicy
    # sent to the subresource is dropped, never applied.
    image = json.dumps({"spec": {"containers": [{"name": "app", "image": "other:1"}]}})
    c.kc("patch", "pod", name, "-n", NS, "--subresource", "resize", "--patch", image, check=False)
    now = c.pod(name)
    check(now["spec"]["containers"][0]["image"] == c.args.image, "the resize subresource changed the image")
    check(status_of(now, "app")["restartCount"] == 0, "container restarted")
    return detail


def check_ephemeral(c: Cluster, exec_: dict[str, Any], target: dict[str, Any]) -> dict[str, Any]:
    name = "resize"  # the running pod of the resize check
    r = c.kc(
        "debug", name, "-n", NS, f"--image={c.args.image}", "--target=app", "--container=debugger",
        "--", "/bin/busybox", "sleep", "100000",
    )  # fmt: skip
    p = c.pod(name)
    ec = p["spec"]["ephemeralContainers"][0]
    check(ec["name"] == "debugger" and ec.get("targetContainerName") == "app", f"spec: {ec}")

    def running() -> Any:
        p = c.pod(name)
        s = status_of(p, "debugger", "ephemeralContainerStatuses")
        return p if "running" in s["state"] else None

    p = wait("ephemeral container running", 90, running)
    check(status_of(p, "app")["restartCount"] == 0, "app restarted")
    check(condition(p, "Ready")["status"] == "True", "pod no longer Ready")
    detail: dict[str, Any] = {"kubectl_debug": r.stdout.strip()[:200] or r.stderr.strip()[:200]}

    # Validation: only additions, only through the subresource.
    rm = '[{"op":"remove","path":"/spec/ephemeralContainers/0"}]'
    r1 = c.kc("patch", "pod", name, "-n", NS, "--subresource", "ephemeralcontainers", "--type=json", "-p", rm, check=False)
    check(r1.returncode != 0, "removing an ephemeral container was accepted")
    add = json.dumps({"spec": {"ephemeralContainers": [{"name": "x", "image": c.args.image}]}})
    r2 = c.kc("patch", "pod", name, "-n", NS, "--type=strategic", "-p", add, check=False)
    check(r2.returncode != 0, "adding an ephemeral container through a pod update was accepted")
    detail["rejected"] = {"remove": r1.stderr.strip()[:300], "pod-update": r2.stderr.strip()[:300]}

    if c.mode == "real":
        out = c.kc("exec", name, "-n", NS, "-c", "debugger", "--", "/bin/busybox", "echo", "gate-ok").stdout
        check(out.strip() == "gate-ok", f"exec output: {out!r}")
        exec_["status"] = "passed"
        ev = c.wait_event("TargetContainerUnsupported", "process namespace")
        target["reason"] = "rustkube-rt cannot join another container's pid namespace: " + ev["message"]
    return detail


def check_userns(c: Cluster) -> dict[str, Any]:
    bad = c.pod_manifest("userns-hostnet", [c.container("app")], hostUsers=False, hostNetwork=True)
    rejected = c.apply_rejected(bad)
    check("hostNetwork" in rejected or "hostUsers" in rejected, rejected)
    name = "userns"
    c.apply(c.pod_manifest(name, [c.container("app")], hostUsers=False))
    ev = c.wait_event("FailedCreatePodSandBox", "user namespaces are not supported", 60)
    p = c.pod(name)
    check(p["status"]["phase"] == "Pending", f"hostUsers: false pod ran without a user namespace: {p['status']}")
    check(not p["status"].get("containerStatuses") or "running" not in status_of(p, "app")["state"], "container running")
    c.delete_and_wait(name)
    return {"rejected": rejected[:300], "event": ev["message"]}


def check_admission(c: Cluster) -> dict[str, Any]:
    name = "too-big"
    c.apply(c.pod_manifest(name, [c.container("app", resources=res("3", "64Mi"))], nodeName=NODE))
    p = wait("pod rejected", 60, lambda: (lambda p: p if p["status"].get("phase") == "Failed" else None)(c.pod(name)))
    check(p["status"]["reason"] == "OutOfcpu", f"status: {p['status']}")
    check(p["status"]["message"].startswith("Pod was rejected: Node didn't have enough resource: cpu"), p["status"]["message"])
    c.delete_and_wait(name)
    return {"reason": p["status"]["reason"], "message": p["status"]["message"]}


def hog(c: Cluster, name: str, resources: dict[str, Any], mib: int) -> dict[str, Any]:
    """A pod using `mib` MiB: a tmpfs file (real) or a declared figure (fake)."""
    cont = c.container("app", resources=resources)
    spec: dict[str, Any] = {"tolerations": [TOLERATION], "terminationGracePeriodSeconds": 5}
    if c.mode == "real":
        cont["command"] = [
            "/bin/busybox", "sh", "-c",
            f"/bin/busybox dd if=/dev/zero of=/hog/x bs=1M count={mib}; trap 'exit 0' TERM; /bin/busybox sleep 100000 & wait",
        ]  # fmt: skip
        cont["volumeMounts"] = [{"name": "hog", "mountPath": "/hog"}]
        spec["volumes"] = [{"name": "hog", "emptyDir": {"medium": "Memory"}}]
    pod = c.pod_manifest(name, [cont], **spec)
    if c.mode == "fake":
        pod["metadata"]["annotations"] = {FAKE_USAGE: f"{mib}Mi"}
    return pod


def check_eviction(c: Cluster, grace_s: float) -> dict[str, Any]:
    wait("node MemoryPressure=True", 60, lambda: c.node_condition("MemoryPressure") == "True")

    def tainted() -> bool:
        node = json.loads(c.kc("get", "node", NODE, "-o", "json").stdout)
        return any(t["key"] == TOLERATION["key"] for t in node["spec"].get("taints", []))

    wait("memory-pressure taint", 60, tainted)
    t0 = time.monotonic()
    # Created worst-ranked LAST, so creation order cannot explain the result.
    pods = [
        ("guaranteed", {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"cpu": "50m", "memory": "128Mi"}}, 8),
        ("burstable", {"requests": {"cpu": "50m", "memory": "16Mi"}, "limits": {"memory": "256Mi"}}, 48),
        ("best-effort", {}, 96),
    ]
    for name, resources, mib in pods:
        c.apply(hog(c, name, resources, mib))
    for name, _, _ in pods:
        p = c.wait_ready(name, timeout=max(5.0, grace_s - (time.monotonic() - t0) - 5))
        check(p["status"].get("reason") != "Evicted", f"{name} evicted before the soft grace period")
    log(f"eviction pods Ready {time.monotonic() - t0:.1f}s after the taint; soft grace {grace_s:.0f}s")

    # A BestEffort pod that does not tolerate the pressure is not admitted.
    c.apply(c.pod_manifest("rejected", [c.container("app")], nodeName=NODE))
    rej = wait("BestEffort pod rejected", 60, lambda: (lambda p: p if p["status"].get("phase") == "Failed" else None)(c.pod("rejected")))
    check(rej["status"]["reason"] == "Evicted", f"rejected: {rej['status']}")
    check(rej["status"]["message"] == "Pod was rejected: The node had condition: [MemoryPressure]. ", rej["status"]["message"])

    seen: dict[str, float] = {}
    order: list[str] = []
    deadline = time.monotonic() + grace_s + 120
    while len(order) < 3:
        check(time.monotonic() < deadline, f"timed out waiting for evictions; so far {order}")
        for name, _, _ in pods:
            if name not in seen and c.pod(name)["status"].get("reason") == "Evicted":
                seen[name] = time.monotonic()
                order.append(name)
                log(f"evicted: {name} (+{seen[name] - t0:.1f}s)")
        time.sleep(0.2)
    check(order == ["best-effort", "burstable", "guaranteed"], f"eviction order: {order}")
    gaps = [seen[order[i + 1]] - seen[order[i]] for i in range(2)]
    check(min(gaps) >= 2.0, f"more than one pod evicted per monitoring interval: gaps {gaps}")
    be = c.pod("best-effort")
    check(be["status"]["phase"] == "Failed", f"status: {be['status']}")
    msg = be["status"]["message"]
    check(msg.startswith("The node was low on resource: memory. Threshold quantity: "), msg)
    dt = condition(be, "DisruptionTarget")
    check(dt is not None and dt["status"] == "True" and dt["reason"] == "TerminationByKubelet", f"DisruptionTarget: {dt}")
    check(len(c.events("Evicted")) >= 3, "Evicted events missing")
    c.wait_event("EvictionThresholdMet", "Attempting to reclaim memory")
    return {"order": order, "gaps_s": [round(g, 1) for g in gaps], "message": msg, "rejected": rej["status"]["message"]}


# ---------------------------------------------------------------------------


def run(args: argparse.Namespace) -> dict[str, Any]:
    report: dict[str, Any] = {
        "gate": "rk-kubelet-advanced",
        "mode": args.mode,
        "kubectl": subprocess.run([args.kubectl, "version", "--client", "-o", "json"], capture_output=True, text=True, check=False).stdout.strip()[:400],
        "kernel": os.uname().release,
        "checks": [],
    }
    real = args.mode == "real"
    why = args.real_skip_reason or "needs real containers (fake runtime)"

    def record(name: str, fn: Callable[[], dict[str, Any]]) -> None:
        entry: dict[str, Any] = {"name": name}
        log(f"check {name} ...")
        try:
            entry["detail"] = fn()
            entry["status"] = "passed"
        except Skip as e:
            entry.update(status="skipped", reason=str(e))
        except (CheckFailed, subprocess.TimeoutExpired, KeyError, IndexError, json.JSONDecodeError) as e:
            entry.update(status="failed", reason=f"{type(e).__name__}: {e}")
        log(f"check {name}: {entry['status']} {entry.get('reason', '')}")
        report["checks"].append(entry)

    def real_only(name: str, reason: str = "") -> dict[str, Any]:
        """A check that only real containers can prove: `skipped` unless the
        surrounding check marks it passed."""
        entry = {"name": name, "status": "skipped", "reason": reason or why}
        return entry

    strict_order = real_only("sidecars/termination-order-observed-on-real-processes")
    cgroup = real_only("resize/cgroup-files-rewritten")
    exec_ = real_only("ephemeral/kubectl-exec")
    target = real_only(
        "ephemeral/target-process-namespace",
        "rustkube-rt cannot join another container's pid namespace" if real else why,
    )
    idmap = real_only("userns/id-mapped-pod", "rustkube-rt has no user-namespace support: the pod fails closed (checked)")
    composefs = real_only("composefs-erofs-image-mounts", "not implemented")

    with tempfile.TemporaryDirectory(prefix="rk-kubelet-advanced-", dir=args.work_dir or None) as td:
        work = pathlib.Path(td)
        a = Cluster(args, work, "a", [])
        try:
            a.start()
            record("discovery/subresources", lambda: check_discovery(a))
            record("sidecars/start-and-termination-order", lambda: check_sidecars(a, strict_order))
            record("resize/in-place-without-restart", lambda: check_resize(a, cgroup))
            record("ephemeral/kubectl-debug", lambda: check_ephemeral(a, exec_, target))
            record("userns/validation-and-fail-closed", lambda: check_userns(a))
            record("admission/node-allocatable", lambda: check_admission(a))
        except CheckFailed as e:
            report["checks"].append({"name": "server-a", "status": "failed", "reason": str(e), "log": a.tail()})
        finally:
            rc = a.stop()
            report["server_a_exit"] = rc

        grace = 45.0
        b = Cluster(
            args,
            work,
            "b",
            [
                # Hard thresholds that are never met; one soft threshold that
                # always is: pressure from the first pass, evictions only
                # after the grace period (time to create every pod first).
                "--eviction-hard=nodefs.available<1Ki",
                "--eviction-soft=memory.available<1000000Gi",
                f"--eviction-soft-grace-period=memory.available={int(grace)}s",
                "--eviction-max-pod-grace-period=5",
                "--eviction-monitoring-period=3s",
                "--eviction-pressure-transition-period=20s",
            ],
        )
        try:
            b.start()
            record("eviction/memory-pressure-qos-order", lambda: check_eviction(b, grace))
        except CheckFailed as e:
            report["checks"].append({"name": "server-b", "status": "failed", "reason": str(e), "log": b.tail()})
        finally:
            report["server_b_exit"] = b.stop()
        for c in (a, b):
            if any(x["status"] == "failed" for x in report["checks"]):
                report.setdefault("server_logs", {})[c.log_path.name] = c.tail(40)

    report["checks"] += [strict_order, cgroup, exec_, target, idmap, composefs]
    counts = {s: sum(1 for x in report["checks"] if x["status"] == s) for s in ("passed", "failed", "skipped")}
    report["summary"] = counts
    report["status"] = "FAIL" if counts["failed"] else "PASS"
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin-dir", required=True, help="directory of the release rustkube-server-single (+ runtime) binaries")
    ap.add_argument("--kubectl", required=True, help="upstream kubectl v1.37")
    ap.add_argument("--mode", choices=("fake", "real"), default="fake")
    ap.add_argument("--real-skip-reason", default="", help="why real-container checks are skipped (fake mode)")
    ap.add_argument("--image", default="registry.invalid/rustkube/gate:v1", help="busybox image (real mode)")
    ap.add_argument("--registry", default="", help="insecure local registry host:port (real mode)")
    ap.add_argument("--cgroup-parent", default="", help="rt cgroup parent (real mode)")
    ap.add_argument("--cni-conf-dir", default="")
    ap.add_argument("--cni-bin-dir", default="")
    ap.add_argument("--run-dir", default="/run/rk-kubelet-advanced")
    ap.add_argument("--work-dir", default="")
    ap.add_argument("--report-out", default="")
    args = ap.parse_args()
    report = run(args)
    encoded = json.dumps(report, indent=2)
    if args.report_out:
        pathlib.Path(args.report_out).write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
    for x in report["checks"]:
        log(f"{x['status']:>7}  {x['name']}  {x.get('reason', '')}")
    log(f"{report['status']}: {report['summary']}")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
