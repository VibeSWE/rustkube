#!/usr/bin/env python3
"""Shipped-server gate of the Phase-3 build-graph node `rk-kubelet-advanced`.

Drives ONE release `rustkube-server-single` binary with a real, unmodified
`kubectl` v1.37 and checks, through the API only (plus the pod cgroups in
`real` mode):

  * discovery   `pods/resize` and `pods/ephemeralcontainers` are served;
  * sidecars    native sidecars start in order (startup-probe barrier) before
                the main container and are terminated AFTER it, in reverse
                order;
  * resize      `kubectl patch --subresource resize` changes a running
                container's resources without restarting it; a resize that
                does not fit currently available capacity is `Deferred` and
                actuates once capacity is freed; invalid resizes are rejected;
  * ephemeral   `kubectl debug` adds an ephemeral container that runs in the
                pod, is reported, can be exec'ed into (real mode, depends on
                `rk-apiserver-node-proxy`), and joins the target PID namespace
                (real mode);
  * userns      `hostUsers: false` is validated, fails closed without runtime
                support, and runs id-mapped pods in real mode;
  * composefs   ComposeFS/EROFS image mounts (real mode);
  * admission   a pod that does not fit node allocatable is rejected;
  * eviction    under memory pressure the node reports `MemoryPressure`, is
                tainted, rejects BestEffort pods, and evicts one pod per
                interval in QoS order observed via an ordered Kubernetes watch.

Modes:

  fake  `--fake-runtime` (no root, no cgroups): the kubelet state machines,
        the API server and kubectl are real, containers are not. Every check
        that needs a real container is reported `skipped (<reason>)`, never
        `passed`. Produces `PREFLIGHT-PASS` / `PREFLIGHT-FAIL` (`release_pass:
        false`) and can NEVER be read as the release verdict.
  real  `--spawn-runtime` as root on cgroup v2 (see run.sh): real containers.
        Produces the release verdict `PASS` / `FAIL` (`release_pass: true`
        ONLY when every required check passes AND teardown is clean).

Checks are registered in one table (`CHECKS`). Worker D's real-runtime checks
are loaded automatically from `tools/kubelet-advanced/real_runtime_checks.py`
when present.
"""

from __future__ import annotations

import argparse
import dataclasses
import glob
import hashlib
import http.server
import json
import os
import pathlib
import queue
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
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
    try:
        print(f"[kubelet-advanced] {msg}", file=sys.stderr, flush=True)
    except OSError:
        pass


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise CheckFailed(msg)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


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


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 16)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def collect_binary_info(bin_dir: pathlib.Path, mode: str) -> dict[str, Any]:
    server_bin = bin_dir / "rustkube-server-single"
    check(server_bin.is_file(), f"missing binary: {server_bin}")
    ver = subprocess.run(
        [str(server_bin), "--version"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    check(
        ver.returncode == 0 and bool((ver.stdout or ver.stderr).strip()),
        f"{server_bin} --version failed ({ver.returncode}): {ver.stderr.strip()}",
    )
    info: dict[str, Any] = {
        "path": str(server_bin.resolve()),
        "version": (ver.stdout or ver.stderr).strip(),
        "sha256": sha256_file(server_bin),
        "runtime_binaries": {},
    }
    if mode == "real":
        for name in ("rustkube-anchor", "rustkube-rt", "rustkube-launch"):
            p = bin_dir / name
            if p.is_file():
                info["runtime_binaries"][name] = sha256_file(p)
    return info


def is_k8s_not_found(proc: subprocess.CompletedProcess[str]) -> bool:
    """True only when kubectl returned an explicit Kubernetes NotFound error."""
    if proc.returncode == 0:
        return False
    err = proc.stderr or ""
    low = err.lower()
    if any(
        bad in low
        for bad in (
            "connection refused",
            "unable to connect",
            "i/o timeout",
            "timed out",
            "eof",
            "unauthorized",
            "forbidden",
            "internalerror",
        )
    ):
        return False
    return "(NotFound)" in err or ("not found" in low and "error from server" in low)


def parse_cpu_millis(raw: str) -> int:
    s = raw.strip()
    if s.endswith("m"):
        return int(s[:-1])
    if s.endswith("n"):
        return int(s[:-1]) // 1_000_000
    if s.endswith("u"):
        return int(s[:-1]) // 1_000
    return int(round(float(s) * 1000))


class ProbeBarrierServer:
    """In-process HTTP server on 127.0.0.1 for deterministic probe/hook barriers."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.gates: dict[str, threading.Event] = {
            "/s1-startup": threading.Event(),
            "/s2-startup": threading.Event(),
            "/main-prestop": threading.Event(),
        }
        self.hits: dict[str, list[float]] = {}
        self.hit_events: dict[str, threading.Event] = {
            "/s1-startup": threading.Event(),
            "/s2-startup": threading.Event(),
            "/main-prestop": threading.Event(),
            "/s2-prestop": threading.Event(),
        }
        self.released_at: dict[str, float] = {}
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                now = time.monotonic()
                with parent.lock:
                    parent.hits.setdefault(path, []).append(now)
                    ev = parent.hit_events.get(path)
                if ev is not None:
                    ev.set()

                if path in ("/s1-startup", "/s2-startup"):
                    code = 200 if parent.gates[path].is_set() else 503
                    self.send_response(code)
                    self.end_headers()
                    self.wfile.write(b"ok\n" if code == 200 else b"wait\n")
                elif path == "/main-prestop":
                    # Block until test releases the barrier (or safety timeout).
                    parent.gates["/main-prestop"].wait(timeout=20.0)
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"prestop-done\n")
                elif path == "/s2-prestop":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"s2-prestop-done\n")
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def release(self, path: str) -> float:
        now = time.monotonic()
        with self.lock:
            self.released_at[path] = now
        self.gates[path].set()
        return now

    def wait_hit(self, path: str, timeout: float = 30.0) -> float:
        ok = self.hit_events[path].wait(timeout=timeout)
        check(ok, f"timed out waiting for HTTP barrier hit on {path}")
        with self.lock:
            return self.hits[path][0]

    def hit_count(self, path: str) -> int:
        with self.lock:
            return len(self.hits.get(path, []))

    def close(self) -> None:
        for ev in self.gates.values():
            ev.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5.0)


class PodWatcher:
    """Ordered Kubernetes NDJSON pod watch stream via `kubectl get --raw`."""

    def __init__(self, cluster: Cluster, namespace: str, resource_version: str) -> None:
        self.cluster = cluster
        self.namespace = namespace
        self.resource_version = resource_version
        self.events: queue.Queue[tuple[str, dict[str, Any], float] | BaseException | None] = queue.Queue()
        self.proc: subprocess.Popen[str] | None = None
        self.stderr_tail: list[str] = []
        self._thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None

    def start(self) -> None:
        path = f"/api/v1/namespaces/{self.namespace}/pods?watch=1&resourceVersion={self.resource_version}"
        cmd = [
            self.cluster.kubectl,
            f"--kubeconfig={self.cluster.kubeconfig}",
            "--request-timeout=0",
            "get",
            "--raw",
            path,
        ]
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

        def read_stdout() -> None:
            proc = self.proc
            if proc is None or proc.stdout is None:
                self.events.put(None)
                return
            try:
                for line in proc.stdout:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError as e:
                        self.events.put(CheckFailed(f"invalid watch JSON line: {line[:200]!r}: {e}"))
                        return
                    ev_type = str(ev.get("type", ""))
                    obj = ev.get("object")
                    if isinstance(obj, dict):
                        self.events.put((ev_type, obj, time.monotonic()))
            except BaseException as e:  # noqa: BLE001
                self.events.put(e)
            finally:
                self.events.put(None)

        def read_stderr() -> None:
            proc = self.proc
            if proc is None or proc.stderr is None:
                return
            for line in proc.stderr:
                self.stderr_tail.append(line.rstrip())
                if len(self.stderr_tail) > 20:
                    self.stderr_tail.pop(0)

        self._thread = threading.Thread(target=read_stdout, daemon=True)
        self._stderr_thread = threading.Thread(target=read_stderr, daemon=True)
        self._thread.start()
        self._stderr_thread.start()

    def next_event(self, timeout: float) -> tuple[str, dict[str, Any], float] | None:
        try:
            item = self.events.get(timeout=timeout)
        except queue.Empty:
            return None
        if item is None:
            raise CheckFailed(f"pod watch stream ended unexpectedly (stderr: {self.stderr_tail})")
        if isinstance(item, BaseException):
            raise CheckFailed(f"pod watch error: {item} (stderr: {self.stderr_tail})") from item
        return item

    def close(self) -> None:
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
            except OSError:
                pass
            self.proc = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self._stderr_thread is not None:
            self._stderr_thread.join(timeout=2.0)


class Cluster:
    """One `rustkube-server-single server --single-node` process."""

    def __init__(self, args: argparse.Namespace, work: pathlib.Path, tag: str, extra: list[str]):
        self.args = args
        self.mode: str = args.mode
        self.kubectl: str = args.kubectl
        self.data = work / f"data-{tag}"
        self.run_dir = pathlib.Path(args.run_dir) / tag
        self.log_path = work / f"server-{tag}.log"
        self.kubeconfig = self.data / "admin.kubeconfig"
        self.proc: subprocess.Popen[bytes] | None = None
        self.started_at: float = 0.0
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
            run_dir = self.run_dir
            run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            cmd += [
                "--spawn-runtime", "--stop-runtime-on-exit",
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
        self.started_at = time.monotonic()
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
        ver = self.kc("version", "-o", "json", check=False)
        check(ver.returncode == 0 and bool(ver.stdout.strip()), f"kubectl version failed: {ver.stderr}")
        log("server ready: ok")

    def stop(self) -> int | None:
        if self.proc is None:
            return None
        if self.proc.poll() is None:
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

    def get(self, kind: str, name: str, namespace: str = NS) -> dict[str, Any]:
        return json.loads(self.kc("get", kind, name, "-n", namespace, "-o", "json").stdout)

    def pod(self, name: str, namespace: str = NS) -> dict[str, Any]:
        return self.get("pod", name, namespace=namespace)

    def node(self) -> dict[str, Any]:
        return json.loads(self.kc("get", "node", NODE, "-o", "json").stdout)

    def node_allocatable_cpu_millis(self) -> int:
        raw = self.node().get("status", {}).get("allocatable", {}).get("cpu", "")
        check(bool(raw), f"node {NODE} has no status.allocatable.cpu")
        return parse_cpu_millis(str(raw))

    def apply(self, obj: dict[str, Any]) -> None:
        self.kc("apply", "-f", "-", stdin=json.dumps(obj))

    def apply_rejected(self, obj: dict[str, Any]) -> str:
        r = self.kc("apply", "-f", "-", stdin=json.dumps(obj), check=False)
        check(r.returncode != 0, f"{obj['metadata']['name']}: the API server accepted an invalid pod")
        return r.stderr.strip()

    def node_condition(self, ty: str) -> str | None:
        r = self.kc("get", "node", NODE, "-o", "json", check=False)
        if r.returncode != 0 or not r.stdout.strip():
            return None
        node = json.loads(r.stdout)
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

    def diagnostics(self, namespace: str = NS) -> dict[str, Any]:
        """Best-effort snapshot of pods, node conditions, and recent events on failure."""
        diag: dict[str, Any] = {}
        try:
            r = self.kc("get", "pods", "-n", namespace, "-o", "json", check=False, timeout=15)
            if r.returncode == 0 and r.stdout.strip():
                pods = json.loads(r.stdout).get("items", [])
                diag["pods"] = [
                    {
                        "name": p.get("metadata", {}).get("name"),
                        "phase": p.get("status", {}).get("phase"),
                        "reason": p.get("status", {}).get("reason"),
                        "message": p.get("status", {}).get("message"),
                        "conditions": p.get("status", {}).get("conditions", []),
                        "initContainerStatuses": p.get("status", {}).get("initContainerStatuses", []),
                        "containerStatuses": p.get("status", {}).get("containerStatuses", []),
                        "ephemeralContainerStatuses": p.get("status", {}).get("ephemeralContainerStatuses", []),
                    }
                    for p in pods
                ]
        except Exception as e:  # noqa: BLE001
            diag["pods_error"] = str(e)
        try:
            r = self.kc("get", "events", "-A", "-o", "json", check=False, timeout=15)
            if r.returncode == 0 and r.stdout.strip():
                items = json.loads(r.stdout).get("items", [])
                diag["events"] = [
                    {
                        "reason": e.get("reason"),
                        "type": e.get("type"),
                        "object": e.get("involvedObject", {}).get("name"),
                        "message": e.get("message", "")[:300],
                    }
                    for e in items[-30:]
                ]
        except Exception as e:  # noqa: BLE001
            diag["events_error"] = str(e)
        try:
            r = self.kc("get", "node", NODE, "-o", "json", check=False, timeout=15)
            if r.returncode == 0 and r.stdout.strip():
                node = json.loads(r.stdout)
                diag["node"] = {
                    "conditions": node.get("status", {}).get("conditions", []),
                    "taints": node.get("spec", {}).get("taints", []),
                    "allocatable": node.get("status", {}).get("allocatable", {}),
                }
        except Exception as e:  # noqa: BLE001
            diag["node_error"] = str(e)
        return diag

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

    def pod_manifest(
        self, name: str, containers: list[dict[str, Any]], namespace: str = NS, **spec: Any
    ) -> dict[str, Any]:
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": namespace},
            "spec": {
                "automountServiceAccountToken": False,
                "terminationGracePeriodSeconds": 30,
                "containers": containers,
                **spec,
            },
        }

    def wait_ready(self, name: str, timeout: float = 120, namespace: str = NS) -> dict[str, Any]:
        def ready() -> Any:
            p = self.pod(name, namespace=namespace)
            conds = {c["type"]: c["status"] for c in p.get("status", {}).get("conditions", [])}
            return p if conds.get("Ready") == "True" else None

        return wait(f"pod {name} Ready", timeout, ready)

    def wait_not_found(self, name: str, timeout: float = 120, namespace: str = NS) -> None:
        def gone() -> bool:
            r = self.kc("get", "pod", name, "-n", namespace, check=False)
            if r.returncode == 0:
                return False
            if is_k8s_not_found(r):
                return True
            raise CheckFailed(
                f"GET pod {name} failed with non-NotFound error ({r.returncode}): {r.stderr.strip()}"
            )

        wait(f"pod {name} NotFound", timeout, gone)

    def delete_and_wait(self, name: str, timeout: float = 120, namespace: str = NS) -> None:
        r = self.kc("delete", "pod", name, "-n", namespace, "--wait=false", check=False)
        if r.returncode != 0 and not is_k8s_not_found(r):
            raise CheckFailed(f"delete pod {name} failed ({r.returncode}): {r.stderr.strip()}")
        self.wait_not_found(name, timeout=timeout, namespace=namespace)


@dataclasses.dataclass
class CheckContext:
    """Single context passed to every registered gate check."""

    cluster: Cluster
    namespace: str
    mode: str
    report: dict[str, Any]
    state: dict[str, Any]
    real_skip_reason: str = ""


@dataclasses.dataclass(frozen=True)
class CheckSpec:
    """One registered gate check."""

    name: str
    cluster: str  # "a" or "b"
    needs_real: bool
    fn: Callable[[CheckContext], dict[str, Any]]
    required: bool = True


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
# Optional Worker D real-runtime check plugin (`real_runtime_checks.py`).
# ---------------------------------------------------------------------------


class _RealRuntimeAdapter:
    """Adapts a `CheckContext` to Worker D's duck-typed real-runtime check interface."""

    def __init__(self, ctx: CheckContext) -> None:
        self._ctx = ctx
        c = ctx.cluster
        self.namespace: str = ctx.namespace
        self.image: str = str(c.args.image)
        self.state_dir: pathlib.Path = c.data / "kubelet-rt"
        self.run_dir: pathlib.Path = c.run_dir
        self.pods_dir: pathlib.Path = c.data / "kubelet" / "pods"

    def kc(
        self, *args: str, stdin: str | None = None, check: bool = True, timeout: float = 60
    ) -> subprocess.CompletedProcess[str]:
        return self._ctx.cluster.kc(*args, stdin=stdin, check=check, timeout=timeout)

    def pod(self, name: str) -> dict[str, Any]:
        return self._ctx.cluster.pod(name, namespace=self.namespace)

    def apply(self, manifest: dict[str, Any]) -> None:
        self._ctx.cluster.apply(manifest)

    def apply_rejected(self, manifest: dict[str, Any]) -> str:
        return self._ctx.cluster.apply_rejected(manifest)

    def wait_ready(self, name: str, timeout: float = 90.0) -> dict[str, Any]:
        return self._ctx.cluster.wait_ready(name, timeout=timeout, namespace=self.namespace)

    def delete_and_wait(self, name: str, timeout: float = 60.0) -> None:
        self._ctx.cluster.delete_and_wait(name, timeout=timeout, namespace=self.namespace)

    def events(self, reason: str | None = None) -> list[dict[str, Any]]:
        if reason is None:
            out = self.kc("get", "events", "-n", self.namespace, "-o", "json").stdout
            return json.loads(out).get("items", [])
        return self._ctx.cluster.events(reason)


def _wrap_real_runtime_check(
    fn: Callable[[Any], dict[str, Any]],
    foreign_err: type[BaseException] | None,
) -> Callable[[CheckContext], dict[str, Any]]:
    def _wrapped(ctx: CheckContext) -> dict[str, Any]:
        adapter = _RealRuntimeAdapter(ctx)
        try:
            return fn(adapter)
        except BaseException as e:
            if foreign_err is not None and isinstance(e, foreign_err):
                raise CheckFailed(str(e)) from e
            raise

    return _wrapped


def load_real_runtime_checks() -> dict[str, Callable[[CheckContext], dict[str, Any]]]:
    """Import Worker D's `real_runtime_checks.py` if present next to this script."""
    script_dir = str(pathlib.Path(__file__).resolve().parent)
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    try:
        import real_runtime_checks  # type: ignore[import-not-found]
    except ModuleNotFoundError as e:
        if e.name == "real_runtime_checks":
            return {}
        raise
    foreign_err = getattr(real_runtime_checks, "CheckFailed", None)
    if not (isinstance(foreign_err, type) and issubclass(foreign_err, BaseException)):
        foreign_err = None
    out: dict[str, Callable[[CheckContext], dict[str, Any]]] = {}
    table = getattr(real_runtime_checks, "CHECKS", None)
    if isinstance(table, dict):
        for k, v in table.items():
            if callable(v):
                out[str(k)] = v
    aliases = {
        "ephemeral/target-process-namespace": (
            "check_ephemeral_target_pid",
            "check_ephemeral_target_pid_namespace",
        ),
        "userns/id-mapped-pod": (
            "check_userns_id_mapped_pod",
            "check_userns_idmapped_pod",
        ),
        "composefs-erofs-image-mounts": (
            "check_composefs_erofs_image_mounts",
            "check_composefs_erofs_rootfs",
        ),
    }
    for check_name, attrs in aliases.items():
        if check_name in out:
            continue
        for attr in attrs:
            fn = getattr(real_runtime_checks, attr, None)
            if callable(fn):
                out[check_name] = _wrap_real_runtime_check(fn, foreign_err)
                break
    return out


# ---------------------------------------------------------------------------
# Checks. Each takes one CheckContext, returns a detail dict, or raises
# CheckFailed / Skip.
# ---------------------------------------------------------------------------


def check_discovery(ctx: CheckContext) -> dict[str, Any]:
    c = ctx.cluster
    doc = json.loads(c.kc("get", "--raw", "/api/v1").stdout)
    check(doc.get("groupVersion") == "v1", f"unexpected discovery groupVersion: {doc.get('groupVersion')!r}")
    resources = doc.get("resources")
    check(isinstance(resources, list), f"discovery resources not a list: {type(resources)}")
    found = {}
    for r in resources:
        if r.get("name") in ("pods/resize", "pods/ephemeralcontainers"):
            check(sorted(r["verbs"]) == ["get", "patch", "update"], f"{r['name']} verbs {r['verbs']}")
            check(r["kind"] == "Pod" and r["namespaced"], f"{r['name']}: {r}")
            found[r["name"]] = sorted(r["verbs"])
    check(len(found) == 2, f"subresources missing from discovery: {found}")
    return found


def check_sidecars(ctx: CheckContext) -> dict[str, Any]:
    """Proves native sidecar start ordering with HTTP startupProbe barriers
    (no timestamp ties) and termination ordering with preStop + process delays.
    """
    c = ctx.cluster
    ns = ctx.namespace
    name = "sidecar-order"
    barrier = ProbeBarrierServer()
    try:
        def http_probe(path: str) -> dict[str, Any]:
            return {
                "httpGet": {"host": "127.0.0.1", "port": barrier.port, "path": path},
                "periodSeconds": 1,
                "failureThreshold": 60,
                "timeoutSeconds": 2,
            }

        def http_prestop(path: str) -> dict[str, Any]:
            return {
                "preStop": {
                    "httpGet": {"host": "127.0.0.1", "port": barrier.port, "path": path}
                }
            }

        s1_spec = c.container(
            "s1",
            "/bin/busybox sleep 2",
            restartPolicy="Always",
            startupProbe=http_probe("/s1-startup"),
        )
        s2_spec = c.container(
            "s2",
            "/bin/busybox sleep 2",
            restartPolicy="Always",
            startupProbe=http_probe("/s2-startup"),
            lifecycle=http_prestop("/s2-prestop"),
        )
        main_spec = c.container(
            "main",
            "/bin/busybox sleep 2",
            lifecycle=http_prestop("/main-prestop"),
        )
        pod = c.pod_manifest(
            name,
            [main_spec],
            namespace=ns,
            initContainers=[s1_spec, s2_spec],
        )
        pod["metadata"]["finalizers"] = ["gate.rustkube.io/hold"]
        c.apply(pod)

        # Barrier 1: s1 is actively being startup-probed (receiving 503).
        # Wait for status publication of s1 running, and prove neither s2 nor
        # main has started yet.
        _t_s1_probed = barrier.wait_hit("/s1-startup", timeout=60.0)

        def s1_gated_status() -> Any:
            p1 = c.pod(name, namespace=ns)
            s1_st = status_of(p1, "s1", "initContainerStatuses")
            return p1 if "running" in s1_st["state"] else None

        p1 = wait("s1 running while gated on startupProbe", 30, s1_gated_status)
        s1_st = status_of(p1, "s1", "initContainerStatuses")
        s2_st = status_of(p1, "s2", "initContainerStatuses")
        main_st = status_of(p1, "main")
        check(s1_st.get("started") is not True, f"s1 marked started while startupProbe returned 503: {s1_st}")
        check("running" not in s2_st["state"] and barrier.hit_count("/s2-startup") == 0, f"s2 started before s1 startup probe passed: {s2_st}")
        check("running" not in main_st["state"], f"main started before s1 startup probe passed: {main_st}")

        # Release s1 startup gate; wait for s2 to start and hit its startup barrier.
        t_s1_released = barrier.release("/s1-startup")
        t_s2_probed = barrier.wait_hit("/s2-startup", timeout=60.0)
        check(t_s2_probed >= t_s1_released, f"s2 probed before s1 released: {t_s2_probed} < {t_s1_released}")

        def s2_gated_status() -> Any:
            p2 = c.pod(name, namespace=ns)
            s1_st2 = status_of(p2, "s1", "initContainerStatuses")
            s2_st2 = status_of(p2, "s2", "initContainerStatuses")
            return p2 if (s1_st2.get("started") is True and "running" in s2_st2["state"]) else None

        p2 = wait("s2 running while gated on startupProbe", 30, s2_gated_status)
        s2_st2 = status_of(p2, "s2", "initContainerStatuses")
        main_st2 = status_of(p2, "main")
        check(s2_st2.get("started") is not True, f"s2 marked started while startupProbe returned 503: {s2_st2}")
        check("running" not in main_st2["state"], f"main started before s2 startup probe passed: {main_st2}")

        # Release s2 startup gate; main may now start and pod becomes Ready 3/3.
        t_s2_released = barrier.release("/s2-startup")
        p = c.wait_ready(name, namespace=ns)
        s1, s2 = (status_of(p, n, "initContainerStatuses") for n in ("s1", "s2"))
        main = status_of(p, "main")
        for s in (s1, s2):
            check(s.get("started") is True and s["ready"] is True, f"sidecar not started/ready: {s}")
        check("running" in main["state"] and main["ready"] is True, f"main not running/ready: {main}")
        start = [ts(s["state"]["running"]["startedAt"]) for s in (s1, s2, main)]
        check(start == sorted(start), f"start timestamps s1, s2, main violated: {start}")
        table = c.kc("get", "pod", name, "-n", ns, "--no-headers").stdout.split()
        check(len(table) >= 2 and table[1] == "3/3", f"kubectl READY column: {table}")

        # Termination: delete pod (held by finalizer). Both main and s2 preStop
        # hooks must fire concurrently while main's preStop is held.
        c.kc("delete", "pod", name, "-n", ns, "--wait=false")
        t_main_prestop = barrier.wait_hit("/main-prestop", timeout=30.0)
        t_s2_prestop = barrier.wait_hit("/s2-prestop", timeout=30.0)
        barrier.release("/main-prestop")

        def all_terminated() -> Any:
            cur = c.pod(name, namespace=ns)
            sts = [status_of(cur, n, "initContainerStatuses") for n in ("s1", "s2")] + [status_of(cur, "main")]
            return cur if all("terminated" in s["state"] for s in sts) else None

        p = wait("every container terminated (pod held by a finalizer)", 90, all_terminated)
        fin = {
            n: ts(status_of(p, n, f)["state"]["terminated"]["finishedAt"])
            for n, f in (("s1", "initContainerStatuses"), ("s2", "initContainerStatuses"), ("main", "containerStatuses"))
        }
        check(fin["main"] <= fin["s2"] <= fin["s1"], f"termination order main, s2, s1 violated: {fin}")
        killing_msgs = [e.get("message", "") for e in c.events("Killing")]
        for cname in ("main", "s2", "s1"):
            check(
                any(f"Stopping container {cname}" in m for m in killing_msgs),
                f"missing Killing event for {cname}: {killing_msgs}",
            )
        ctx.state["sidecar_fin"] = fin
        ctx.state["sidecar_prestop_concurrent"] = True

        c.kc("patch", "pod", name, "-n", ns, "--type=json", "-p", '[{"op":"remove","path":"/metadata/finalizers"}]')
        c.wait_not_found(name, timeout=60, namespace=ns)
        return {
            "ready_column": table[1],
            "barrier_s2_after_s1_release_s": round(t_s2_probed - t_s1_released, 3),
            "prestop_concurrent_delta_s": round(abs(t_s2_prestop - t_main_prestop), 3),
            "finished_after_main_s": {"s2": fin["s2"] - fin["main"], "s1": fin["s1"] - fin["main"]},
        }
    finally:
        barrier.close()


def check_sidecars_real_processes(ctx: CheckContext) -> dict[str, Any]:
    fin = ctx.state.get("sidecar_fin")
    check(isinstance(fin, dict), "sidecars/start-and-termination-order did not produce termination timestamps")
    s2_gap = fin["s2"] - fin["main"]
    s1_gap = fin["s1"] - fin["s2"]
    # main, s2, and s1 each sleep 2 s on SIGTERM: a sidecar signalled together
    # with main or with a later sidecar cannot achieve >= 1 s strict separation.
    check(s2_gap >= 1, f"s2 was not stopped after main exited: {fin}")
    check(s1_gap >= 1, f"s1 was not stopped after s2 exited: {fin}")
    return {"s2_minus_main_s": s2_gap, "s1_minus_s2_s": s1_gap}


def resize_patch(cpu: str, mem: str) -> str:
    return json.dumps({"spec": {"containers": [{"name": "app", "resources": res(cpu, mem)}]}})


def cgroup_file(c: Cluster, uid: str, name: str) -> str:
    hits = glob.glob(f"{c.args.cgroup_parent}/*/pod-{uid}/ctr-*/{name}")
    check(len(hits) == 1, f"expected one container leaf {name} for pod {uid}: {hits}")
    return pathlib.Path(hits[0]).read_text().strip()


def check_resize(ctx: CheckContext) -> dict[str, Any]:
    c = ctx.cluster
    ns = ctx.namespace
    name = "resize"
    alloc_m = c.node_allocatable_cpu_millis()
    check(alloc_m >= 800, f"node allocatable CPU too small for resize check: {alloc_m}m")

    c.apply(c.pod_manifest(name, [c.container("app", resources=res("100m", "64Mi"))], namespace=ns))
    before = c.wait_ready(name, namespace=ns)
    before_gen = int(before["metadata"].get("generation", 1))
    st0 = status_of(before, "app")
    check(st0.get("resources", {}).get("limits") == {"cpu": "100m", "memory": "64Mi"}, f"status resources: {st0}")
    check(st0.get("allocatedResources") == {"cpu": "100m", "memory": "64Mi"}, f"allocatedResources: {st0}")

    c.kc("patch", "pod", name, "-n", ns, "--subresource", "resize", "--patch", resize_patch("200m", "128Mi"))

    def actuated_to(cpu: str, mem: str) -> Any:
        p = c.pod(name, namespace=ns)
        lim = status_of(p, "app").get("resources", {}).get("limits")
        return p if lim == {"cpu": cpu, "memory": mem} else None

    after = wait("resized resources in status", 60, lambda: actuated_to("200m", "128Mi"))
    st1 = status_of(after, "app")
    check(st1["restartCount"] == 0, f"container restarted: {st1}")
    check(st1["containerID"] == st0["containerID"], "container was recreated")
    check(st1["state"]["running"]["startedAt"] == st0["state"]["running"]["startedAt"], "container restarted")
    check(after["status"]["qosClass"] == "Guaranteed", "QoS changed")
    wait(
        "resize conditions cleared",
        30,
        lambda: not [x for x in c.pod(name, namespace=ns)["status"]["conditions"] if x["type"].startswith("PodResize")],
    )
    check(after["status"].get("observedGeneration", 0) >= before_gen + 1, f"observedGeneration: {after['status']}")
    c.wait_event("ResizeStarted", "Pod resize started")
    c.wait_event("ResizeCompleted", "Pod resize completed")
    detail: dict[str, Any] = {
        "node_allocatable_cpu_m": alloc_m,
        "limits": st1["resources"]["limits"],
        "restartCount": st1["restartCount"],
    }

    # Admission (Finding #28, upstream PodResizeValidator): a resize requesting
    # more than total node.status.allocatable.cpu (> N) MUST be rejected with
    # 403 Forbidden (NodeCapacity) before reaching the kubelet.
    over_m = alloc_m + 1000
    r_cap = c.kc(
        "patch", "pod", name, "-n", ns, "--subresource", "resize",
        "--patch", resize_patch(f"{over_m}m", "128Mi"), check=False,
    )
    check(r_cap.returncode != 0, f"resize exceeding node allocatable ({over_m}m > {alloc_m}m) was accepted")
    check(
        "forbidden" in r_cap.stderr.lower()
        and ("allocatable" in r_cap.stderr.lower() or "nodecapacity" in r_cap.stderr.lower()),
        f"unexpected NodeCapacity admission error: {r_cap.stderr.strip()}",
    )
    detail["rejected_node_capacity"] = r_cap.stderr.strip()[:300]

    # Deferred resize: request fits the node's total allocatable (passes
    # upstream PodResizeValidator) but exceeds currently available capacity
    # while `resize-blocker` occupies `N - 500m` and target resizes to `N - 200m`.
    blocker_name = "resize-blocker"
    blocker_m = alloc_m - 500
    deferred_m = alloc_m - 200
    c.apply(c.pod_manifest(blocker_name, [c.container("hold", resources=res(f"{blocker_m}m", "64Mi"))], namespace=ns))
    try:
        c.wait_ready(blocker_name, namespace=ns)
        c.kc(
            "patch", "pod", name, "-n", ns, "--subresource", "resize",
            "--patch", resize_patch(f"{deferred_m}m", "128Mi"),
        )
        pending = wait("PodResizePending", 60, lambda: condition(c.pod(name, namespace=ns), "PodResizePending"))
        check(pending["reason"] == "Deferred", f"pending: {pending}")
        check("Node didn't have enough resource: cpu" in pending["message"], f"pending: {pending}")
        st2 = status_of(c.pod(name, namespace=ns), "app")
        check(st2["resources"]["limits"]["cpu"] == "200m" and st2["restartCount"] == 0, f"deferred resize: {st2}")
        detail["deferred"] = pending["message"]
    finally:
        c.delete_and_wait(blocker_name, namespace=ns)

    # Once capacity is freed, the Deferred resize actuates without restart.
    def actuated_deferred() -> Any:
        p = c.pod(name, namespace=ns)
        lim = status_of(p, "app").get("resources", {}).get("limits", {})
        if lim.get("memory") == "128Mi" and lim.get("cpu"):
            return p if parse_cpu_millis(str(lim["cpu"])) == deferred_m else None
        return None

    wait("deferred resize actuated after blocker freed", 60, actuated_deferred)
    wait("pending cleared", 60, lambda: condition(c.pod(name, namespace=ns), "PodResizePending") is None)
    st_after_unblock = status_of(c.pod(name, namespace=ns), "app")
    check(st_after_unblock["containerID"] == st0["containerID"] and st_after_unblock["restartCount"] == 0, f"restarted after deferred actuation: {st_after_unblock}")

    # Resize back to 200m / 128Mi so cgroup verification sees exact known limits.
    c.kc("patch", "pod", name, "-n", ns, "--subresource", "resize", "--patch", resize_patch("200m", "128Mi"))
    after_revert = wait("resized back to 200m/128Mi", 60, lambda: actuated_to("200m", "128Mi"))
    wait(
        "resize conditions cleared after revert",
        30,
        lambda: not [x for x in c.pod(name, namespace=ns)["status"]["conditions"] if x["type"].startswith("PodResize")],
    )
    ctx.state["resize_pod_name"] = name
    ctx.state["resize_pod_uid"] = after_revert["metadata"]["uid"]

    # Validation (upstream ValidatePodResize): the QoS class may not change.
    qos = json.dumps({"spec": {"containers": [{"name": "app", "resources": {"limits": None}}]}})
    r = c.kc("patch", "pod", name, "-n", ns, "--subresource", "resize", "--patch", qos, check=False)
    check(r.returncode != 0, "a resize that changes the QoS class was accepted")
    check(
        ("is invalid" in r.stderr.lower() or "forbidden" in r.stderr.lower())
        and ("Pod QOS Class may not change" in r.stderr or "QOS" in r.stderr or "QoS" in r.stderr),
        f"unexpected QoS rejection error: {r.stderr}",
    )
    detail["rejected"] = {"qos-change": r.stderr.strip()[:300]}

    # Upstream `dropNonResizeUpdates`: non-resize fields sent to /resize MUST be
    # silently dropped by a successful patch, leaving spec.containers[0].image
    # unchanged.
    image = json.dumps({"spec": {"containers": [{"name": "app", "image": "other:1"}]}})
    c.kc("patch", "pod", name, "-n", ns, "--subresource", "resize", "--patch", image, check=True)
    now = c.pod(name, namespace=ns)
    check(now["spec"]["containers"][0]["image"] == c.args.image, "the resize subresource changed the image")
    check(status_of(now, "app")["restartCount"] == 0, "container restarted")
    return detail


def check_resize_cgroup_files(ctx: CheckContext) -> dict[str, Any]:
    uid = ctx.state.get("resize_pod_uid")
    check(isinstance(uid, str) and bool(uid), "resize/in-place-without-restart did not record pod UID")
    mem = cgroup_file(ctx.cluster, uid, "memory.max")
    cpu = cgroup_file(ctx.cluster, uid, "cpu.max")
    check(mem == str(128 << 20), f"memory.max = {mem}")
    check(cpu == "20000 100000", f"cpu.max = {cpu}")
    return {"memory.max": mem, "cpu.max": cpu}


def check_ephemeral(ctx: CheckContext) -> dict[str, Any]:
    c = ctx.cluster
    ns = ctx.namespace
    name = str(ctx.state.get("resize_pod_name", "resize"))
    r = c.kc(
        "debug", name, "-n", ns, f"--image={c.args.image}", "--target=app", "--container=debugger",
        "--", "/bin/busybox", "sleep", "100000",
    )
    p = c.pod(name, namespace=ns)
    ec = p["spec"]["ephemeralContainers"][0]
    check(ec["name"] == "debugger" and ec.get("targetContainerName") == "app", f"spec: {ec}")

    def running() -> Any:
        cur = c.pod(name, namespace=ns)
        s = status_of(cur, "debugger", "ephemeralContainerStatuses")
        return cur if "running" in s["state"] else None

    p = wait("ephemeral container running", 90, running)
    check(status_of(p, "app")["restartCount"] == 0, "app restarted")
    ready_cond = condition(p, "Ready")
    check(ready_cond is not None and ready_cond["status"] == "True", "pod no longer Ready")
    ctx.state["ephemeral_pod_name"] = name
    ctx.state["ephemeral_container_name"] = "debugger"
    detail: dict[str, Any] = {"kubectl_debug": r.stdout.strip()[:200] or r.stderr.strip()[:200]}

    # Validation: only additions, only through the subresource. Assert the
    # specific Kubernetes validation causes (never any arbitrary non-zero exit).
    rm = '[{"op":"remove","path":"/spec/ephemeralContainers/0"}]'
    r1 = c.kc(
        "patch", "pod", name, "-n", ns, "--subresource", "ephemeralcontainers",
        "--type=json", "-p", rm, check=False,
    )
    check(r1.returncode != 0, "removing an ephemeral container was accepted")
    check(
        "is invalid" in r1.stderr.lower()
        and "ephemeralContainers" in r1.stderr
        and "may not be removed" in r1.stderr,
        f"unexpected ephemeral-remove error: {r1.stderr.strip()}",
    )

    add = json.dumps({"spec": {"ephemeralContainers": [{"name": "x", "image": c.args.image}]}})
    r2 = c.kc("patch", "pod", name, "-n", ns, "--type=strategic", "-p", add, check=False)
    check(r2.returncode != 0, "adding an ephemeral container through a pod update was accepted")
    check(
        "is invalid" in r2.stderr.lower() and "pod updates may not change fields other than" in r2.stderr,
        f"unexpected main-pod ephemeral-add error: {r2.stderr.strip()}",
    )
    detail["rejected"] = {"remove": r1.stderr.strip()[:300], "pod-update": r2.stderr.strip()[:300]}
    return detail


def check_ephemeral_exec(ctx: CheckContext) -> dict[str, Any]:
    c = ctx.cluster
    ns = ctx.namespace
    name = str(ctx.state.get("ephemeral_pod_name", "resize"))
    cname = str(ctx.state.get("ephemeral_container_name", "debugger"))
    r = c.kc("exec", name, "-n", ns, "-c", cname, "--", "/bin/busybox", "echo", "gate-ok", check=False)
    if r.returncode != 0:
        err = r.stderr.strip()
        low = err.lower()
        if any(tok in low for tok in ("404", "405", "501", "not found", "method not allowed", "upgrade", "exec")):
            raise CheckFailed(
                "kubectl exec into ephemeral container failed "
                "(depends on build-graph node `rk-apiserver-node-proxy` serving `pods/exec` "
                f"on `rustkube-server-single`): {err}"
            )
        raise CheckFailed(f"kubectl exec failed ({r.returncode}): {err}")
    check(r.stdout.strip() == "gate-ok", f"exec output: {r.stdout!r}")
    return {"stdout": r.stdout.strip()}


def check_unwired_real_runtime(feature: str) -> Callable[[CheckContext], dict[str, Any]]:
    def _stub(_ctx: CheckContext) -> dict[str, Any]:
        raise CheckFailed(
            f"required real-runtime check for {feature} is not yet wired "
            "(supply tools/kubelet-advanced/real_runtime_checks.py from Worker D)"
        )

    return _stub


def check_userns(ctx: CheckContext) -> dict[str, Any]:
    c = ctx.cluster
    ns = ctx.namespace
    bad = c.pod_manifest("userns-hostnet", [c.container("app")], namespace=ns, hostUsers=False, hostNetwork=True)
    rejected = c.apply_rejected(bad)
    check(
        "is invalid" in rejected.lower() and "hostNetwork" in rejected and "hostUsers" in rejected,
        f"unexpected hostUsers+hostNetwork validation error: {rejected}",
    )
    probe = c.kc("get", "pod", "userns-hostnet", "-n", ns, check=False)
    check(is_k8s_not_found(probe), f"rejected pod userns-hostnet unexpectedly exists or errored: {probe.stderr}")

    # When real mode has Worker D's id-mapped pod check wired, real runtime
    # supports hostUsers: false so fail-closed-without-support applies only to
    # fake mode (or real mode before Worker D lands).
    if ctx.mode == "real" and ctx.state.get("has_real_userns_check"):
        bad_pid = c.pod_manifest("userns-hostpid", [c.container("app")], namespace=ns, hostUsers=False, hostPID=True)
        rej_pid = c.apply_rejected(bad_pid)
        check("is invalid" in rej_pid.lower() and "hostUsers" in rej_pid, f"unexpected hostPID error: {rej_pid}")
        probe_pid = c.kc("get", "pod", "userns-hostpid", "-n", ns, check=False)
        check(is_k8s_not_found(probe_pid), f"rejected pod userns-hostpid unexpectedly exists: {probe_pid.stderr}")
        return {"rejected_hostNetwork": rejected[:300], "rejected_hostPID": rej_pid[:300]}

    name = "userns"
    c.apply(c.pod_manifest(name, [c.container("app")], namespace=ns, hostUsers=False))
    ev = c.wait_event("FailedCreatePodSandBox", "user namespaces are not supported", 60)
    p = c.pod(name, namespace=ns)
    check(p["status"]["phase"] == "Pending", f"hostUsers: false pod ran without a user namespace: {p['status']}")
    check(not p["status"].get("containerStatuses") or "running" not in status_of(p, "app")["state"], "container running")
    c.delete_and_wait(name, namespace=ns)
    return {"rejected": rejected[:300], "event": ev["message"]}


def check_admission(ctx: CheckContext) -> dict[str, Any]:
    c = ctx.cluster
    ns = ctx.namespace
    name = "too-big"
    alloc_m = c.node_allocatable_cpu_millis()
    ask = f"{alloc_m + 1000}m"
    c.apply(c.pod_manifest(name, [c.container("app", resources=res(ask, "64Mi"))], namespace=ns, nodeName=NODE))
    p = wait(
        "pod rejected",
        60,
        lambda: (lambda cur: cur if cur["status"].get("phase") == "Failed" else None)(c.pod(name, namespace=ns)),
    )
    check(p["status"]["reason"] == "OutOfcpu", f"status: {p['status']}")
    check(
        p["status"]["message"].startswith("Pod was rejected: Node didn't have enough resource: cpu"),
        p["status"]["message"],
    )
    for cs in p["status"].get("containerStatuses", []):
        check(
            not cs.get("containerID")
            and "running" not in cs.get("state", {})
            and "terminated" not in cs.get("state", {})
            and cs.get("started") is not True,
            f"rejected pod started container: {cs}",
        )
    c.delete_and_wait(name, namespace=ns)
    return {"requested_cpu": ask, "reason": p["status"]["reason"], "message": p["status"]["message"]}


def hog(c: Cluster, name: str, resources: dict[str, Any], mib: int, namespace: str = NS) -> dict[str, Any]:
    """A pod using `mib` MiB: a tmpfs file (real) or a declared figure (fake)."""
    cont = c.container("app", resources=resources)
    spec: dict[str, Any] = {"tolerations": [TOLERATION], "terminationGracePeriodSeconds": 5}
    if c.mode == "real":
        cont["command"] = [
            "/bin/busybox", "sh", "-c",
            f"/bin/busybox dd if=/dev/zero of=/hog/x bs=1M count={mib}; trap 'exit 0' TERM; /bin/busybox sleep 100000 & wait",
        ]
        cont["volumeMounts"] = [{"name": "hog", "mountPath": "/hog"}]
        spec["volumes"] = [{"name": "hog", "emptyDir": {"medium": "Memory"}}]
    pod = c.pod_manifest(name, [cont], namespace=namespace, **spec)
    if c.mode == "fake":
        pod["metadata"]["annotations"] = {FAKE_USAGE: f"{mib}Mi"}
    return pod


def check_eviction(ctx: CheckContext) -> dict[str, Any]:
    c = ctx.cluster
    ns = ctx.namespace
    grace_s = float(ctx.state["eviction_grace_s"])
    wait("node MemoryPressure=True", 60, lambda: c.node_condition("MemoryPressure") == "True")

    def tainted() -> bool:
        node = c.node()
        return any(t["key"] == TOLERATION["key"] for t in node["spec"].get("taints", []))

    wait("memory-pressure taint", 60, tainted)
    # Anchor the soft-grace clock to server start (the earliest instant pressure
    # could have been observed), never after waiting for the taint.
    t_earliest = c.started_at

    # Capture current list resourceVersion and open an ordered watch BEFORE
    # creating workload pods so every eviction transition arrives in strict RV
    # order without serial client polling skew.
    initial_list = json.loads(c.kc("get", "pods", "-n", ns, "-o", "json").stdout)
    rv0 = str(initial_list.get("metadata", {}).get("resourceVersion", "0"))
    watcher = PodWatcher(c, ns, rv0)
    watcher.start()
    try:
        # Created worst-ranked LAST, so creation order cannot explain the result.
        pods = [
            ("guaranteed", {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"cpu": "50m", "memory": "128Mi"}}, 8),
            ("burstable", {"requests": {"cpu": "50m", "memory": "16Mi"}, "limits": {"memory": "256Mi"}}, 48),
            ("best-effort", {}, 96),
        ]
        target_names = {n for n, _, _ in pods}
        for name, resources, mib in pods:
            c.apply(hog(c, name, resources, mib, namespace=ns))
        for name, _, _ in pods:
            rem = max(10.0, grace_s - (time.monotonic() - t_earliest) - 3.0)
            p = c.wait_ready(name, timeout=rem, namespace=ns)
            check(p["status"].get("reason") != "Evicted", f"{name} evicted before the soft grace period")
        log(f"eviction pods Ready {time.monotonic() - t_earliest:.1f}s after server start; soft grace {grace_s:.0f}s")

        # A BestEffort pod that does not tolerate the pressure is not admitted.
        c.apply(c.pod_manifest("rejected", [c.container("app")], namespace=ns, nodeName=NODE))
        rej = wait(
            "BestEffort pod rejected",
            60,
            lambda: (lambda cur: cur if cur["status"].get("phase") == "Failed" else None)(c.pod("rejected", namespace=ns)),
        )
        check(rej["status"]["reason"] == "Evicted", f"rejected: {rej['status']}")
        check(
            rej["status"]["message"] == "Pod was rejected: The node had condition: [MemoryPressure]. ",
            rej["status"]["message"],
        )

        seen_at: dict[str, float] = {}
        seen_rv: dict[str, int] = {}
        order: list[str] = []
        deadline = time.monotonic() + grace_s + 120.0
        while len(order) < 3:
            rem = deadline - time.monotonic()
            check(rem > 0, f"timed out waiting for evictions via watch; so far {order}")
            ev = watcher.next_event(timeout=min(rem, 5.0))
            if ev is None:
                continue
            _ev_type, obj, recv_t = ev
            pname = obj.get("metadata", {}).get("name", "")
            if pname not in target_names or pname in seen_at:
                continue
            if obj.get("status", {}).get("reason") == "Evicted":
                rv = int(obj.get("metadata", {}).get("resourceVersion", "0"))
                seen_at[pname] = recv_t
                seen_rv[pname] = rv
                order.append(pname)
                log(f"evicted (watch rv={rv}): {pname} (+{recv_t - t_earliest:.1f}s)")
    finally:
        watcher.close()

    check(order == ["best-effort", "burstable", "guaranteed"], f"eviction order: {order}")
    check(
        seen_rv["best-effort"] < seen_rv["burstable"] < seen_rv["guaranteed"],
        f"eviction resourceVersions not strictly increasing: {seen_rv}",
    )
    gaps = [seen_at[order[i + 1]] - seen_at[order[i]] for i in range(2)]
    check(min(gaps) >= 1.5, f"more than one pod evicted per monitoring interval: gaps {gaps}")

    be = c.pod("best-effort", namespace=ns)
    check(be["status"]["phase"] == "Failed", f"status: {be['status']}")
    msg = be["status"]["message"]
    check(msg.startswith("The node was low on resource: memory. Threshold quantity: "), msg)
    dt = condition(be, "DisruptionTarget")
    check(dt is not None and dt["status"] == "True" and dt["reason"] == "TerminationByKubelet", f"DisruptionTarget: {dt}")
    evicted_ev_names = {e.get("involvedObject", {}).get("name") for e in c.events("Evicted")}
    check(
        {"best-effort", "burstable", "guaranteed"}.issubset(evicted_ev_names),
        f"Evicted events missing one or more victims: {evicted_ev_names}",
    )
    c.wait_event("EvictionThresholdMet", "Attempting to reclaim memory")
    return {
        "order": order,
        "resource_versions": seen_rv,
        "gaps_s": [round(g, 2) for g in gaps],
        "message": msg,
        "rejected": rej["status"]["message"],
    }


# ---------------------------------------------------------------------------
# Central check registration table.
# ---------------------------------------------------------------------------


def build_check_table(
    real_plugins: dict[str, Callable[[CheckContext], dict[str, Any]]] | None = None,
) -> tuple[CheckSpec, ...]:
    plugins = real_plugins if real_plugins is not None else load_real_runtime_checks()
    return (
        CheckSpec("discovery/subresources", "a", False, check_discovery),
        CheckSpec("sidecars/start-and-termination-order", "a", False, check_sidecars),
        CheckSpec("sidecars/termination-order-observed-on-real-processes", "a", True, check_sidecars_real_processes),
        CheckSpec("resize/in-place-without-restart", "a", False, check_resize),
        CheckSpec("resize/cgroup-files-rewritten", "a", True, check_resize_cgroup_files),
        CheckSpec("ephemeral/kubectl-debug", "a", False, check_ephemeral),
        CheckSpec("ephemeral/kubectl-exec", "a", True, check_ephemeral_exec),
        CheckSpec(
            "ephemeral/target-process-namespace",
            "a",
            True,
            plugins.get("ephemeral/target-process-namespace", check_unwired_real_runtime("target-process-namespace attachment")),
        ),
        CheckSpec("userns/validation-and-fail-closed", "a", False, check_userns),
        CheckSpec(
            "userns/id-mapped-pod",
            "a",
            True,
            plugins.get("userns/id-mapped-pod", check_unwired_real_runtime("hostUsers: false id-mapped pod")),
        ),
        CheckSpec(
            "composefs-erofs-image-mounts",
            "a",
            True,
            plugins.get("composefs-erofs-image-mounts", check_unwired_real_runtime("ComposeFS/EROFS image mounts")),
        ),
        CheckSpec("admission/node-allocatable", "a", False, check_admission),
        CheckSpec("eviction/memory-pressure-qos-order", "b", False, check_eviction),
    )


def compute_verdict(
    mode: str,
    checks: list[dict[str, Any]],
    table: tuple[CheckSpec, ...],
    teardown: dict[str, Any],
) -> tuple[str, bool, dict[str, int]]:
    """Compute `(status, release_pass, summary)` from checks and teardown state.

    * `real` mode: release verdict (`PASS` / `FAIL`). `PASS` and `release_pass=True`
      require EVERY required check in `table` to have status `passed`, zero
      failures, zero skips, and `teardown["ok"] is True`.
    * `fake` mode: pre-flight verdict (`PREFLIGHT-PASS` / `PREFLIGHT-FAIL`),
      NEVER `PASS` and ALWAYS `release_pass=False`. Requires every
      non-`needs_real` check to have status `passed`, zero failures, and
      `teardown["ok"] is True`.
    """
    counts = {s: sum(1 for x in checks if x.get("status") == s) for s in ("passed", "failed", "skipped")}
    by_name = {x["name"]: x for x in checks if "name" in x}
    teardown_ok = bool(teardown.get("ok"))

    if mode == "real":
        all_required_passed = all(
            spec.name in by_name and by_name[spec.name].get("status") == "passed"
            for spec in table
            if spec.required
        )
        ok = all_required_passed and counts["failed"] == 0 and counts["skipped"] == 0 and teardown_ok
        return ("PASS" if ok else "FAIL"), ok, counts

    # Fake mode: distinct pre-flight result, never a release verdict.
    all_fake_required_passed = all(
        spec.name in by_name and by_name[spec.name].get("status") == "passed"
        for spec in table
        if spec.required and not spec.needs_real
    )
    ok = all_fake_required_passed and counts["failed"] == 0 and teardown_ok
    return ("PREFLIGHT-PASS" if ok else "PREFLIGHT-FAIL"), False, counts


def unescape_proc_mount_path(raw: str) -> str:
    """Decode octal escape sequences (e.g. `\\040`) in `/proc/mounts` fields."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw)


def mounts_beneath(
    root: pathlib.Path,
    proc_mounts_path: pathlib.Path = pathlib.Path("/proc/mounts"),
) -> list[str]:
    """Return mount points in `proc_mounts_path` at or beneath `root` (component-wise).

    Fails closed (returns a sentinel diagnostic string) if `proc_mounts_path`
    cannot be read, so callers never run `shutil.rmtree` blindly over a tree
    with unverified mounts.
    """
    roots: list[pathlib.Path] = [root]
    try:
        resolved = root.resolve()
        if resolved not in roots:
            roots.append(resolved)
    except OSError:
        pass
    try:
        text = proc_mounts_path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [f"<unreadable {proc_mounts_path}: {e}>"]
    found: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        mp = unescape_proc_mount_path(parts[1])
        mp_path = pathlib.Path(mp)
        if any(mp_path == r or mp_path.is_relative_to(r) for r in roots):
            if mp not in seen:
                seen.add(mp)
                found.append(mp)
    return found


def safe_cleanup_work_dir(
    work: pathlib.Path,
    *,
    proc_mounts_path: pathlib.Path = pathlib.Path("/proc/mounts"),
    rmtree_fn: Callable[[pathlib.Path], None] | None = None,
) -> list[str]:
    """Remove `work` ONLY if no mounts remain beneath it; never crash on EBUSY.

    Returns a list of teardown error strings (empty on clean removal). When any
    mount survives beneath `work`, `shutil.rmtree` is skipped and the directory
    tree is preserved for inspection.
    """
    if not work.exists():
        return []
    surviving = mounts_beneath(work, proc_mounts_path=proc_mounts_path)
    if surviving:
        msg = f"surviving mounts beneath {work}; preserved directory tree: {surviving!r}"
        log(f"teardown error: {msg}")
        return [msg]
    rm = rmtree_fn if rmtree_fn is not None else shutil.rmtree
    try:
        rm(work)
    except OSError as e:
        msg = f"failed to remove work dir {work} ({e}); preserved directory tree"
        log(f"teardown error: {msg}")
        return [msg]
    return []


def evaluate_teardown(
    server_a_exit: int | None,
    server_b_exit: int | None,
    extra_errors: list[str] | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    if server_a_exit != 0:
        errors.append(f"server-a exited with {server_a_exit!r} (expected 0)")
    if server_b_exit != 0:
        errors.append(f"server-b exited with {server_b_exit!r} (expected 0)")
    if extra_errors:
        errors.extend(extra_errors)
    return {
        "server_a_exit": server_a_exit,
        "server_b_exit": server_b_exit,
        "ok": len(errors) == 0,
        "errors": errors,
    }


def execute_check(spec: CheckSpec, ctx: CheckContext) -> dict[str, Any]:
    entry: dict[str, Any] = {"name": spec.name, "needs_real": spec.needs_real, "required": spec.required}
    if spec.needs_real and ctx.mode != "real":
        entry["status"] = "skipped"
        entry["reason"] = ctx.real_skip_reason or "needs real containers (fake runtime)"
        log(f"check {spec.name}: skipped {entry['reason']}")
        return entry
    log(f"check {spec.name} ...")
    try:
        entry["detail"] = spec.fn(ctx)
        entry["status"] = "passed"
    except Skip as e:
        entry["status"] = "skipped"
        entry["reason"] = str(e)
    except (CheckFailed, subprocess.TimeoutExpired, KeyError, IndexError, json.JSONDecodeError, OSError) as e:
        entry["status"] = "failed"
        entry["reason"] = f"{type(e).__name__}: {e}"
        entry["diagnostics"] = ctx.cluster.diagnostics(namespace=ctx.namespace)
    log(f"check {spec.name}: {entry['status']} {entry.get('reason', '')}")
    return entry


def run(args: argparse.Namespace) -> dict[str, Any]:
    real_plugins = load_real_runtime_checks()
    table = build_check_table(real_plugins)
    bin_info = collect_binary_info(pathlib.Path(args.bin_dir), args.mode)
    report: dict[str, Any] = {
        "gate": "rk-kubelet-advanced",
        "mode": args.mode,
        "verdict_kind": "release" if args.mode == "real" else "preflight",
        "binary": bin_info,
        "kubectl": subprocess.run(
            [args.kubectl, "version", "--client", "-o", "json"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()[:400],
        "kernel": os.uname().release,
        "checks": [],
    }
    why = args.real_skip_reason or "needs real containers (fake runtime)"

    work = pathlib.Path(tempfile.mkdtemp(prefix="rk-kubelet-advanced-", dir=args.work_dir or None))
    cleaned_up = False
    try:
        a = Cluster(args, work, "a", [])
        state_a: dict[str, Any] = {"has_real_userns_check": "userns/id-mapped-pod" in real_plugins}
        try:
            a.start()
            ctx_a = CheckContext(a, NS, args.mode, report, state_a, real_skip_reason=why)
            for spec in table:
                if spec.cluster == "a":
                    report["checks"].append(execute_check(spec, ctx_a))
        except CheckFailed as e:
            report["checks"].append(
                {"name": "server-a", "status": "failed", "reason": str(e), "log": a.tail()}
            )
        finally:
            rc_a = a.stop()
            report["server_a_exit"] = rc_a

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
        state_b: dict[str, Any] = {"eviction_grace_s": grace}
        try:
            b.start()
            ctx_b = CheckContext(b, NS, args.mode, report, state_b, real_skip_reason=why)
            for spec in table:
                if spec.cluster == "b":
                    report["checks"].append(execute_check(spec, ctx_b))
        except CheckFailed as e:
            report["checks"].append(
                {"name": "server-b", "status": "failed", "reason": str(e), "log": b.tail()}
            )
        finally:
            rc_b = b.stop()
            report["server_b_exit"] = rc_b

        captured_logs = {cl.log_path.name: cl.tail(60) for cl in (a, b)}
        cleanup_errors = safe_cleanup_work_dir(work)
        cleaned_up = True

        teardown = evaluate_teardown(
            report["server_a_exit"],
            report["server_b_exit"],
            extra_errors=cleanup_errors,
        )
        if cleanup_errors:
            teardown["preserved_work_dir"] = str(work)
        report["teardown"] = teardown
        status, release_pass, counts = compute_verdict(args.mode, report["checks"], table, teardown)
        report["summary"] = counts
        report["status"] = status
        report["release_pass"] = release_pass

        if status not in ("PASS", "PREFLIGHT-PASS"):
            report["server_logs"] = captured_logs
    finally:
        if not cleaned_up:
            safe_cleanup_work_dir(work)

    return report


def write_report_atomic(path: pathlib.Path, encoded: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".tmp.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(encoded + "\n")
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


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
        write_report_atomic(pathlib.Path(args.report_out), encoded)
    print(encoded)
    for x in report["checks"]:
        log(f"{x['status']:>7}  {x['name']}  {x.get('reason', '')}")
    log(f"{report['status']} (release_pass={report['release_pass']}): {report['summary']} teardown={report['teardown']}")
    ok_statuses = {"PASS"} if args.mode == "real" else {"PREFLIGHT-PASS"}
    return 0 if report["status"] in ok_statuses else 1


if __name__ == "__main__":
    sys.exit(main())
