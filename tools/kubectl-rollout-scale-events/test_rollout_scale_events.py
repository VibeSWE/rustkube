#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-rollout-scale-events`: live unmodified
`kubectl` (v1.36 / v1.37 / v1.38 skew matrix) rollout management (`status`,
`history`, `undo`, `undo --to-revision`, `restart`, `pause`, `resume`),
`kubectl scale` via the `/scale` subresource (`--current-replicas`,
`--resource-version`, `--dry-run=server`, scale to zero), `kubectl events
--watch` / `kubectl get events` (`events.k8s.io/v1` <-> `core/v1` cohabitation),
and `kubectl describe` showing controller/scheduler/kubelet events against live
HTTPS `rk-apiserver` + live `rk-controller-manager` Deployment/ReplicaSet
controllers.

Executes BOTH:
  1. Targeted exit-criteria E2E tests across every selected pinned `kubectl`
     slot (`1.36`, `1.37`, `1.38`), asserting real controller convergence,
     `/scale` wire paths/status codes via `/requests`, live `events --watch`
     streaming, and `describe` event tables for ConfigMap/Deployment/Pod.
  2. The repository's registered `GROUPS["rollout-scale-events"]` capability
     group (all 40 Phase-1 built-in steps under `--profile full-cluster`,
     excluding only the 6 Phase-2 `apiextensions.k8s.io/v1` CRD steps) across
     every selected slot with 0 skips.
"""

from __future__ import annotations

import argparse
import dataclasses
import http.client
import json
import os
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
GOLDEN_DIR = SKEW_DIR / "golden" / "k3s-v1.37.3" / "full-cluster" / "rollout-scale-events"

sys.path.insert(0, str(SKEW_DIR))
from skewharness import install as skew_install  # noqa: E402
from skewharness.cli import (  # noqa: E402
    Interrupted,
    RunOwner,
    SignalGuard,
    _server_facts,
    base_env,
    execute_plan,
    overall_status,
    render_table,
)
from skewharness.groups import GROUPS  # noqa: E402
from skewharness.kube import KubeClient  # noqa: E402
from skewharness.util import (  # noqa: E402
    defer_signals,
    kill_children,
    kill_process_group,
    register_child,
    run_in_group,
    unregister_child,
)

DEFAULT_STARTUP_TIMEOUT_S = 30.0
IMG_V1 = "registry.k8s.io/pause:3.10.1"
IMG_V2 = "registry.k8s.io/pause:3.9"

# Phase-2 `apiextensions.k8s.io/v1` CRD steps excluded from Phase-1 gate.
PHASE2_CRD_STEP_IDS = frozenset(
    {
        "crd-create",
        "crd-established",
        "crd-served",
        "mk-widget",
        "scale-crd",
        "get-scale-crd",
    }
)

# Independent pinned 40-step built-in Phase-1 expectation for `GROUPS["rollout-scale-events"]`,
# cross-checked against both `GROUPS["rollout-scale-events"].build()` and the checked-in
# `k3s-v1.37.3/full-cluster/rollout-scale-events` golden transcripts.
EXPECTED_ROLLOUT_SCALE_EVENTS_STEP_IDS = frozenset(
    {
        "mk-deploy",
        "scale",
        "get-scale",
        "scale-precondition",
        "scale-dry-run",
        "pause",
        "pause-again",
        "paused-spec",
        "resume",
        "resume-again",
        "history-1",
        "set-image",
        "history-2",
        "history-revision",
        "undo",
        "undo-image",
        "history-3",
        "undo-missing-revision",
        "restart",
        "restart-annotation",
        "status-no-watch",
        "status-wait",
        "rs-owned",
        "mk-target",
        "mk-event",
        "events-for",
        "events-core-v1",
        "events-types-filter",
        "describe-cm",
        "events-watch",
        "events-watch-initial",
        "mk-event-2",
        "events-watch-new",
        "events-watch-stop",
        "events-controller",
        "events-scheduler-kubelet",
        "describe-deployment",
        "describe-deployment-events",
        "scale-to-zero",
        "pods-gone",
    }
)


def expect(cond: object, msg: object = "assertion failed") -> None:
    """Always-on check that cannot be stripped by `python3 -O` / `PYTHONOPTIMIZE`."""
    if not cond:
        raise AssertionError(str(msg))


def expect_negative_exit(rc: int, context: str) -> None:
    """Assert a strictly non-zero non-timeout, non-signal exit code (`0 < rc < 124`)."""
    expect(0 < rc < 124, f"{context}: expected 0 < rc < 124, got rc={rc}")


class HarnessShutdownError(RuntimeError):
    """Raised on the normal exit path when the live harness fails graceful shutdown."""


class HarnessServer:
    """Manages a live `rk-apiserver` (`client_go_harness`) subprocess with
    real mTLS authn, RBAC authz, built-in admission, live `rk-controller-manager`
    controllers, and simulated Pod scheduling/readiness lifecycle."""

    def __init__(
        self,
        binary: Path,
        workdir: Path,
        guard: SignalGuard,
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT_S,
    ) -> None:
        self.binary = binary
        self.workdir = workdir
        self.guard = guard
        self.startup_timeout = startup_timeout
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.readonly_kubeconfig = workdir / "reader.kubeconfig"
        self.proc: subprocess.Popen[bytes] | None = None
        self.pgid: int | None = None
        self.url = ""
        self.admin_url = ""
        self.shutdown_error: str | None = None

    def _read_ready_line(self, proc: subprocess.Popen[bytes]) -> str:
        if proc.stdout is None:
            raise RuntimeError("harness stdout pipe is unavailable")
        fd = proc.stdout.fileno()
        deadline = time.monotonic() + self.startup_timeout
        buf = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"harness did not emit READY within {self.startup_timeout:.1f}s "
                    f"(partial stdout={bytes(buf)!r})"
                )
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise TimeoutError(
                    f"harness did not emit READY within {self.startup_timeout:.1f}s "
                    f"(partial stdout={bytes(buf)!r})"
                )
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            nl = chunk.find(b"\n")
            if nl != -1:
                buf.extend(chunk[: nl + 1])
                break
            buf.extend(chunk)
        return buf.decode("utf-8", errors="replace")

    @staticmethod
    def _drain_stderr(proc: subprocess.Popen[bytes], timeout: float = 0.5) -> str:
        if proc.stderr is None:
            return ""
        fd = proc.stderr.fileno()
        deadline = time.monotonic() + timeout
        chunks: list[bytes] = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                break
            data = os.read(fd, 4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode("utf-8", errors="replace")

    def _cleanup(self, *, graceful: bool) -> str | None:
        shutdown_error: str | None = None
        with self.guard.deferred():
            proc = self.proc
            pgid = self.pgid
            if proc is None:
                return None
            try:
                if graceful and self.guard.received is None:
                    if not self.admin_url:
                        shutdown_error = "harness admin_url was not initialized before shutdown"
                    elif proc.poll() is not None:
                        stderr = self._drain_stderr(proc)
                        shutdown_error = (
                            f"harness exited prematurely with rc={proc.returncode} (stderr={stderr!r})"
                        )
                    else:
                        try:
                            self.admin_request("POST", "/shutdown")
                        except Exception as exc:  # noqa: BLE001 - fall back to hard kill
                            shutdown_error = f"POST /shutdown failed: {exc}"
                        else:
                            try:
                                rc = proc.wait(timeout=10)
                            except subprocess.TimeoutExpired:
                                shutdown_error = "harness did not exit within 10s after POST /shutdown"
                            else:
                                if rc != 0:
                                    stderr = self._drain_stderr(proc)
                                    shutdown_error = (
                                        f"harness exited with non-zero rc={rc} (stderr={stderr!r})"
                                    )
                elif proc.poll() is None and pgid is not None:
                    try:
                        os.killpg(pgid, signal.SIGTERM)
                    except (ProcessLookupError, PermissionError):
                        pass
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        pass
                if pgid is not None:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                else:
                    kill_process_group(proc, signal.SIGKILL)
                if proc.poll() is None:
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
            finally:
                for pipe in (proc.stdout, proc.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError:
                            pass
                self.proc = None
                self.pgid = None
        self.shutdown_error = shutdown_error
        return shutdown_error

    def __enter__(self) -> HarnessServer:
        try:
            with self.guard.deferred():
                proc = subprocess.Popen(
                    [
                        str(self.binary),
                        "--kubeconfig",
                        str(self.kubeconfig),
                        "--readonly-kubeconfig",
                        str(self.readonly_kubeconfig),
                        "--enable-rbac",
                        "--enable-admission",
                        "--enable-controllers",
                        "--simulate-pod-lifecycle",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                    start_new_session=True,
                )
                self.proc = proc
                self.pgid = proc.pid
            line = self._read_ready_line(self.proc)
            if not line.startswith("READY "):
                stderr = self._drain_stderr(self.proc)
                raise RuntimeError(f"harness failed to start: stdout={line!r} stderr={stderr!r}")
            info = json.loads(line.split("READY ", 1)[1])
            if not isinstance(info, dict) or not info.get("url") or not info.get("admin_url"):
                raise RuntimeError(f"malformed READY payload: {info!r}")
            self.url = str(info["url"])
            self.admin_url = str(info["admin_url"])
            return self
        except BaseException:
            self._cleanup(graceful=False)
            raise

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        graceful = exc_type is None and self.guard.received is None
        err = self._cleanup(graceful=graceful)
        if graceful and self.guard.received is None and err is not None:
            raise HarnessShutdownError(f"harness graceful shutdown failed: {err}")

    def admin_request(self, method: str, path: str) -> dict | list:
        u = urlsplit(self.admin_url)
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=15)
        try:
            conn.request(method, path)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            if resp.status != 200:
                raise RuntimeError(f"admin {method} {path} returned {resp.status}: {raw}")
            return json.loads(raw)
        finally:
            conn.close()

    def clear_requests(self) -> None:
        self.admin_request("DELETE", "/requests")

    def get_requests(self) -> list[dict]:
        data = self.admin_request("GET", "/requests")
        expect(isinstance(data, list), f"expected request log list, got {type(data).__name__}")
        return data


class WatchProcess:
    """Manages a background `kubectl events --watch` subprocess in its own
    process group with deferred spawn-and-register, non-blocking output
    collection, and guaranteed cleanup."""

    def __init__(self, cmd: list[str], env: dict[str, str], cwd: Path) -> None:
        self._buf: list[str] = []
        self._err: list[str] = []
        self._lock = threading.Lock()
        self.proc: subprocess.Popen[str] | None = None
        self._t_out: threading.Thread | None = None
        self._t_err: threading.Thread | None = None
        with defer_signals():
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                env=env,
                cwd=cwd,
                start_new_session=True,
            )
            register_child(proc, pgid=proc.pid)
            self.proc = proc
        try:
            self._t_out = threading.Thread(target=self._pump, args=(self.proc.stdout, self._buf), daemon=True)
            self._t_err = threading.Thread(target=self._pump, args=(self.proc.stderr, self._err), daemon=True)
            self._t_out.start()
            self._t_err.start()
        except BaseException:
            self.close()
            raise

    def _pump(self, pipe, dst: list[str]) -> None:
        if pipe is None:
            return
        try:
            for line in pipe:
                with self._lock:
                    dst.append(line)
        except Exception:  # noqa: BLE001
            pass

    def output(self) -> str:
        with self._lock:
            return "".join(self._buf)

    def stderr_text(self) -> str:
        with self._lock:
            return "".join(self._err)

    def wait_for(self, needle: str, timeout: float = 20.0) -> str:
        return self.wait_for_predicate(f"needle {needle!r}", lambda text: needle in text, timeout=timeout)

    def wait_for_predicate(self, desc: str, predicate, timeout: float = 20.0) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            text = self.output()
            if predicate(text):
                return text
            if self.proc is None or self.proc.poll() is not None:
                break
            time.sleep(0.1)
        rc = self.proc.poll() if self.proc is not None else None
        raise AssertionError(
            f"watch output did not satisfy {desc} within {timeout:.1f}s "
            f"(rc={rc}, stdout={self.output()!r}, stderr={self.stderr_text()!r})"
        )

    def close(self) -> tuple[str, str]:
        with defer_signals():
            proc = self.proc
            if proc is not None:
                try:
                    if proc.poll() is None:
                        kill_process_group(proc, signal.SIGTERM)
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            kill_process_group(proc, signal.SIGKILL)
                            try:
                                proc.wait(timeout=3)
                            except subprocess.TimeoutExpired:
                                pass
                    kill_process_group(proc, signal.SIGKILL)
                    if self._t_out is not None:
                        self._t_out.join(timeout=2)
                    if self._t_err is not None:
                        self._t_err.join(timeout=2)
                finally:
                    for pipe in (proc.stdout, proc.stderr):
                        if pipe is not None:
                            try:
                                pipe.close()
                            except OSError:
                                pass
                    unregister_child(proc)
                    self.proc = None
        return self.output(), self.stderr_text()

    def __enter__(self) -> WatchProcess:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()


def _cm(name: str, data: dict[str, str] | None = None) -> dict:
    doc: dict = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}}
    if data is not None:
        doc["data"] = data
    return doc


def _deployment(
    name: str,
    *,
    replicas: int = 2,
    image: str = IMG_V1,
    annotations: dict[str, str] | None = None,
) -> dict:
    meta: dict = {"name": name, "labels": {"app": name}}
    if annotations:
        meta["annotations"] = annotations
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": meta,
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {
                    "terminationGracePeriodSeconds": 1,
                    "containers": [{"name": "app", "image": image}],
                },
            },
        },
    }


def _events_v1(
    name: str,
    *,
    ns: str,
    kind: str,
    target_name: str,
    target_uid: str,
    reason: str,
    note: str,
    event_type: str = "Normal",
) -> dict:
    return {
        "apiVersion": "events.k8s.io/v1",
        "kind": "Event",
        "metadata": {"name": name},
        "eventTime": "2026-01-01T00:00:00.000000Z",
        "reportingController": "rollout-gate.rustkube.dev/test",
        "reportingInstance": "gate-1",
        "action": "Testing",
        "reason": reason,
        "note": note,
        "type": event_type,
        "regarding": {
            "apiVersion": "v1",
            "kind": kind,
            "name": target_name,
            "namespace": ns,
            "uid": target_uid,
        },
    }


def _history_revisions(stdout: str) -> list[int]:
    revs: list[int] = []
    for line in stdout.strip().splitlines():
        parts = line.split()
        if parts and parts[0].isdigit():
            revs.append(int(parts[0]))
    return revs


def _poll_until(desc: str, predicate, timeout: float = 30.0, interval: float = 0.2):
    deadline = time.monotonic() + timeout
    last_err: str | None = None
    while time.monotonic() < deadline:
        ok, val = predicate()
        if ok:
            return val
        last_err = str(val)
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {desc} after {timeout:.1f}s: {last_err}")


class Runner:
    """Executes targeted rollout, scale, events, and describe exit-criteria
    tests for one pinned kubectl slot."""

    def __init__(
        self,
        server: HarnessServer,
        slot: str,
        version: str,
        kubectl: Path,
        workdir: Path,
    ) -> None:
        self.server = server
        self.slot = slot
        self.version = version
        self.kubectl = kubectl
        self.slug = slot.replace(".", "-")
        self.ns = f"rse-{self.slug}"
        self.workdir = workdir / f"kubectl-{slot}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.shared_cache = self.workdir / "disco-cache"
        self.shared_cache.mkdir(parents=True, exist_ok=True)
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []

    def _env(self, extra_env: dict[str, str] | None = None) -> dict[str, str]:
        home = self.workdir / "admin-home"
        home.mkdir(parents=True, exist_ok=True)
        tmp = self.workdir / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": f"{self.kubectl.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "TMPDIR": str(tmp),
            "KUBECONFIG": str(self.server.kubeconfig),
        }
        if extra_env:
            env.update(extra_env)
        return env

    def run_kubectl(
        self,
        *args: str,
        stdin: str | dict | None = None,
        extra_env: dict[str, str] | None = None,
        timeout: float = 45,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            str(self.kubectl),
            f"--kubeconfig={self.server.kubeconfig}",
            f"--cache-dir={self.shared_cache}",
            *args,
        ]
        if stdin is None:
            input_text = None
        elif isinstance(stdin, str):
            input_text = stdin
        else:
            input_text = json.dumps(stdin)
        rc, out, err = run_in_group(cmd, input_text, timeout, self._env(extra_env), self.workdir)
        if rc is None:
            return subprocess.CompletedProcess(cmd, 124, out, err + f"\n<timed out after {timeout}s>")
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def start_watch(self, *args: str) -> WatchProcess:
        cmd = [
            str(self.kubectl),
            f"--kubeconfig={self.server.kubeconfig}",
            f"--cache-dir={self.shared_cache}",
            *args,
        ]
        return WatchProcess(cmd, self._env(), self.workdir)

    def check(self, name: str, fn) -> None:
        t0 = time.monotonic()
        try:
            detail = fn()
            elapsed = time.monotonic() - t0
            self.passed += 1
            print(f"  [PASS] kubectl-{self.slot} ({self.version}) {name} ({elapsed:.2f}s) - {detail}", flush=True)
        except Exception as exc:  # noqa: BLE001
            elapsed = time.monotonic() - t0
            self.failed += 1
            msg = f"kubectl-{self.slot} ({self.version}) {name}: {exc}"
            self.failures.append(msg)
            print(f"  [FAIL] {msg} ({elapsed:.2f}s)", file=sys.stderr, flush=True)

    def _prepare_namespace(self) -> None:
        r_ns = self.run_kubectl("create", "namespace", self.ns)
        expect(r_ns.returncode == 0, f"create namespace {self.ns} failed: {r_ns.stderr}")

        def _sa_ready():
            r = self.run_kubectl("get", "serviceaccount", "default", "-n", self.ns)
            return r.returncode == 0, r.stderr

        _poll_until(f"default ServiceAccount in {self.ns}", _sa_ready, timeout=15.0)

    def _get_json(self, *args: str) -> dict:
        r = self.run_kubectl(*args, "-o", "json")
        expect(r.returncode == 0, f"kubectl {' '.join(args)} failed (rc={r.returncode}): {r.stderr}")
        return json.loads(r.stdout)

    def _wait_history_revs(self, deploy: str, expected: list[int], timeout: float = 30.0) -> str:
        def _pred():
            r = self.run_kubectl("rollout", "history", f"deployment/{deploy}", "-n", self.ns)
            if r.returncode != 0:
                return False, r.stderr
            got = _history_revisions(r.stdout)
            return got == expected, f"got={got} out={r.stdout!r}"

        _poll_until(f"rollout history {deploy} == {expected}", _pred, timeout=timeout)
        r = self.run_kubectl("rollout", "history", f"deployment/{deploy}", "-n", self.ns)
        expect(r.returncode == 0, r.stderr)
        return r.stdout

    def test_01_rollout_status_history_undo_and_restart(self) -> str:
        self._prepare_namespace()

        # 1. Create Deployment/web (rev 1) and wait via `kubectl rollout status`.
        r_create = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            stdin=_deployment(
                "web",
                replicas=2,
                image=IMG_V1,
                annotations={"kubernetes.io/change-cause": "initial deploy"},
            ),
        )
        expect(r_create.returncode == 0, f"create deployment web failed: {r_create.stderr}")

        r_stat1 = self.run_kubectl("rollout", "status", "deployment/web", "-n", self.ns, "--timeout=60s", timeout=65)
        expect(
            r_stat1.returncode == 0 and 'deployment "web" successfully rolled out' in r_stat1.stdout,
            f"rollout status rev1 failed (rc={r_stat1.returncode}): out={r_stat1.stdout!r} err={r_stat1.stderr!r}",
        )
        dep1 = self._get_json("get", "deployment", "web", "-n", self.ns)
        expect(dep1["status"].get("availableReplicas") == 2, dep1["status"])
        expect(dep1["status"].get("updatedReplicas") == 2, dep1["status"])
        conds1 = {c["type"]: c for c in dep1["status"].get("conditions") or []}
        expect(conds1.get("Available", {}).get("status") == "True", conds1)
        expect(conds1.get("Progressing", {}).get("reason") == "NewReplicaSetAvailable", conds1)

        hist1 = self._wait_history_revs("web", [1])
        expect("initial deploy" in hist1, f"change-cause missing from rev 1 history: {hist1!r}")

        # 2. Update image -> rev 2, verify rollout status & history --revision=2.
        r_img = self.run_kubectl("set", "image", "deployment/web", "-n", self.ns, f"app={IMG_V2}")
        expect(r_img.returncode == 0 and "image updated" in r_img.stdout, f"set image failed: {r_img.stderr}")
        r_ann = self.run_kubectl(
            "annotate",
            "deployment/web",
            "-n",
            self.ns,
            "kubernetes.io/change-cause=upgrade to pause 3.9",
            "--overwrite",
        )
        expect(r_ann.returncode == 0, r_ann.stderr)

        r_stat2 = self.run_kubectl("rollout", "status", "deployment/web", "-n", self.ns, "--timeout=60s", timeout=65)
        expect(
            r_stat2.returncode == 0 and 'deployment "web" successfully rolled out' in r_stat2.stdout,
            f"rollout status rev2 failed (rc={r_stat2.returncode}): out={r_stat2.stdout!r} err={r_stat2.stderr!r}",
        )
        self._wait_history_revs("web", [1, 2])
        r_h2 = self.run_kubectl("rollout", "history", "deployment/web", "-n", self.ns, "--revision=2")
        expect(r_h2.returncode == 0 and IMG_V2 in r_h2.stdout, f"history --revision=2: {r_h2.stdout!r} {r_h2.stderr!r}")

        # 3. Default `rollout undo` (rolls back to rev 1 -> becomes rev 3).
        r_undo1 = self.run_kubectl("rollout", "undo", "deployment/web", "-n", self.ns)
        expect(
            r_undo1.returncode == 0 and "deployment.apps/web rolled back" in r_undo1.stdout,
            f"rollout undo failed: out={r_undo1.stdout!r} err={r_undo1.stderr!r}",
        )
        r_stat3 = self.run_kubectl("rollout", "status", "deployment/web", "-n", self.ns, "--timeout=60s", timeout=65)
        expect(
            r_stat3.returncode == 0 and 'deployment "web" successfully rolled out' in r_stat3.stdout,
            f"rollout status rev3 failed: out={r_stat3.stdout!r} err={r_stat3.stderr!r}",
        )
        dep3 = self._get_json("get", "deployment", "web", "-n", self.ns)
        expect(dep3["spec"]["template"]["spec"]["containers"][0]["image"] == IMG_V1, dep3["spec"]["template"])
        self._wait_history_revs("web", [2, 3])

        # 4. Explicit `rollout undo --to-revision=2` -> becomes rev 4 (IMG_V2).
        r_undo2 = self.run_kubectl("rollout", "undo", "deployment/web", "-n", self.ns, "--to-revision=2")
        expect(
            r_undo2.returncode == 0 and "deployment.apps/web rolled back" in r_undo2.stdout,
            f"rollout undo --to-revision=2 failed: out={r_undo2.stdout!r} err={r_undo2.stderr!r}",
        )
        r_stat4 = self.run_kubectl("rollout", "status", "deployment/web", "-n", self.ns, "--timeout=60s", timeout=65)
        expect(
            r_stat4.returncode == 0 and 'deployment "web" successfully rolled out' in r_stat4.stdout,
            f"rollout status rev4 failed: out={r_stat4.stdout!r} err={r_stat4.stderr!r}",
        )
        dep4 = self._get_json("get", "deployment", "web", "-n", self.ns)
        expect(dep4["spec"]["template"]["spec"]["containers"][0]["image"] == IMG_V2, dep4["spec"]["template"])
        self._wait_history_revs("web", [3, 4])

        # 5. Negative check: undo to nonexistent revision -> strict non-zero exit (0 < rc < 124).
        r_undo_bad = self.run_kubectl("rollout", "undo", "deployment/web", "-n", self.ns, "--to-revision=999")
        expect_negative_exit(r_undo_bad.returncode, "rollout undo --to-revision=999")
        expect(
            "unable to find specified revision" in r_undo_bad.stderr,
            f"unexpected error for missing revision: {r_undo_bad.stderr!r}",
        )

        # 6. `rollout restart` sets `kubectl.kubernetes.io/restartedAt` and creates rev 5.
        r_rst = self.run_kubectl("rollout", "restart", "deployment/web", "-n", self.ns)
        expect(
            r_rst.returncode == 0 and "deployment.apps/web restarted" in r_rst.stdout,
            f"rollout restart failed: out={r_rst.stdout!r} err={r_rst.stderr!r}",
        )
        r_stat5 = self.run_kubectl("rollout", "status", "deployment/web", "-n", self.ns, "--timeout=60s", timeout=65)
        expect(
            r_stat5.returncode == 0 and 'deployment "web" successfully rolled out' in r_stat5.stdout,
            f"rollout status rev5 failed: out={r_stat5.stdout!r} err={r_stat5.stderr!r}",
        )
        dep5 = self._get_json("get", "deployment", "web", "-n", self.ns)
        tpl_anns = dep5["spec"]["template"]["metadata"].get("annotations") or {}
        expect("kubectl.kubernetes.io/restartedAt" in tpl_anns, f"missing restartedAt: {tpl_anns}")
        self._wait_history_revs("web", [3, 4, 5])
        return "rollout status + history (rev 1..5) + undo + undo --to-revision + restart OK"

    def test_02_rollout_pause_and_resume(self) -> str:
        r_create = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            stdin=_deployment("pausable", replicas=1, image=IMG_V1),
        )
        expect(r_create.returncode == 0, f"create pausable failed: {r_create.stderr}")
        r_stat = self.run_kubectl("rollout", "status", "deployment/pausable", "-n", self.ns, "--timeout=60s", timeout=65)
        expect(r_stat.returncode == 0 and 'deployment "pausable" successfully rolled out' in r_stat.stdout, r_stat.stdout + r_stat.stderr)

        # Pause + double-pause error.
        r_p = self.run_kubectl("rollout", "pause", "deployment/pausable", "-n", self.ns)
        expect(r_p.returncode == 0 and "deployment.apps/pausable paused" in r_p.stdout, r_p.stdout + r_p.stderr)
        r_p2 = self.run_kubectl("rollout", "pause", "deployment/pausable", "-n", self.ns)
        expect_negative_exit(r_p2.returncode, "double rollout pause")
        expect("already paused" in r_p2.stderr, r_p2.stderr)

        # Mutate image while paused: controller must hold off creating revision 2.
        r_img = self.run_kubectl("set", "image", "deployment/pausable", "-n", self.ns, f"app={IMG_V2}")
        expect(r_img.returncode == 0, r_img.stderr)

        def _paused_cond():
            d = self._get_json("get", "deployment", "pausable", "-n", self.ns)
            conds = {c["type"]: c for c in d.get("status", {}).get("conditions") or []}
            prog = conds.get("Progressing") or {}
            return prog.get("reason") == "DeploymentPaused", prog

        _poll_until("DeploymentPaused condition", _paused_cond, timeout=15.0)
        time.sleep(0.5)
        rss_paused = self._get_json("get", "replicasets", "-n", self.ns, "-l", "app=pausable")
        expect(len(rss_paused["items"]) == 1, f"controller created RS while paused: {len(rss_paused['items'])}")

        r_stat_nw = self.run_kubectl("rollout", "status", "deployment/pausable", "-n", self.ns, "--watch=false")
        expect(r_stat_nw.returncode == 0 and "pausable" in r_stat_nw.stdout, r_stat_nw.stdout + r_stat_nw.stderr)

        # Resume + double-resume error + verify held rollout completes.
        r_res = self.run_kubectl("rollout", "resume", "deployment/pausable", "-n", self.ns)
        expect(r_res.returncode == 0 and "deployment.apps/pausable resumed" in r_res.stdout, r_res.stdout + r_res.stderr)
        r_res2 = self.run_kubectl("rollout", "resume", "deployment/pausable", "-n", self.ns)
        expect_negative_exit(r_res2.returncode, "double rollout resume")
        expect("is not paused" in r_res2.stderr, r_res2.stderr)

        r_stat2 = self.run_kubectl("rollout", "status", "deployment/pausable", "-n", self.ns, "--timeout=60s", timeout=65)
        expect(r_stat2.returncode == 0 and 'deployment "pausable" successfully rolled out' in r_stat2.stdout, r_stat2.stdout + r_stat2.stderr)
        self._wait_history_revs("pausable", [1, 2])
        return "rollout pause (blocks new RS + DeploymentPaused) + resume + convergence OK"

    def test_03_scale_subresource_preconditions_and_zero(self) -> str:
        r_create = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            stdin=_deployment("scalable", replicas=2, image=IMG_V1),
        )
        expect(r_create.returncode == 0, r_create.stderr)
        r_stat = self.run_kubectl("rollout", "status", "deployment/scalable", "-n", self.ns, "--timeout=60s", timeout=65)
        expect(r_stat.returncode == 0, r_stat.stdout + r_stat.stderr)

        # 1. Scale up to 4 and assert wire request hit `/scale`.
        self.server.clear_requests()
        r_up = self.run_kubectl("scale", "deployment/scalable", "-n", self.ns, "--replicas=4")
        expect(r_up.returncode == 0 and "deployment.apps/scalable scaled" in r_up.stdout, r_up.stdout + r_up.stderr)
        reqs = self.server.get_requests()
        scale_path = f"/apis/apps/v1/namespaces/{self.ns}/deployments/scalable/scale"
        expect(
            any(
                q["method"] in ("PUT", "PATCH")
                and urlsplit(q["target"]).path == scale_path
                and q["status"] == 200
                for q in reqs
            ),
            f"expected 200 PUT/PATCH to {scale_path}, got: {reqs}",
        )
        sc_obj = self._get_json("get", "deployment", "scalable", "-n", self.ns, "--subresource=scale")
        expect(
            sc_obj.get("kind") == "Scale"
            and sc_obj.get("apiVersion") == "autoscaling/v1"
            and sc_obj.get("spec", {}).get("replicas") == 4,
            sc_obj,
        )
        r_stat4 = self.run_kubectl("rollout", "status", "deployment/scalable", "-n", self.ns, "--timeout=60s", timeout=65)
        expect(r_stat4.returncode == 0, r_stat4.stdout + r_stat4.stderr)

        # 2. `--current-replicas` match & mismatch.
        r_cur_ok = self.run_kubectl(
            "scale", "deployment/scalable", "-n", self.ns, "--current-replicas=4", "--replicas=3"
        )
        expect(r_cur_ok.returncode == 0 and "scaled" in r_cur_ok.stdout, r_cur_ok.stdout + r_cur_ok.stderr)

        r_cur_bad = self.run_kubectl(
            "scale", "deployment/scalable", "-n", self.ns, "--current-replicas=9", "--replicas=5"
        )
        expect_negative_exit(r_cur_bad.returncode, "scale --current-replicas mismatch")
        expect("Expected replicas to be 9, was 3" in r_cur_bad.stderr, r_cur_bad.stderr)

        # 3. `--resource-version` match & stale mismatch.
        # Retry the read+scale pair on transient 409 conflicts caused by concurrent
        # controller status updates, and reuse the succeeded attempt's pre-scale RV
        # for the stale-RV conflict checks below.
        rv_cur = ""
        r_rv_ok: subprocess.CompletedProcess[str] | None = None
        for attempt in range(10):
            sc_before = self._get_json("get", "deployment", "scalable", "-n", self.ns, "--subresource=scale")
            rv_cur = sc_before["metadata"]["resourceVersion"]
            r_rv_ok = self.run_kubectl(
                "scale",
                "deployment/scalable",
                "-n",
                self.ns,
                f"--resource-version={rv_cur}",
                "--replicas=2",
            )
            if r_rv_ok.returncode == 0 and "scaled" in r_rv_ok.stdout:
                break
            err_l = r_rv_ok.stderr.lower()
            if attempt + 1 < 10 and (
                "resource version" in err_l or "modified" in err_l or "conflict" in err_l
            ):
                time.sleep(0.15)
                continue
            break
        expect(
            r_rv_ok is not None and r_rv_ok.returncode == 0 and "scaled" in r_rv_ok.stdout,
            (r_rv_ok.stdout + r_rv_ok.stderr) if r_rv_ok is not None else "scale attempt missing",
        )

        r_rv_stale = self.run_kubectl(
            "scale",
            "deployment/scalable",
            "-n",
            self.ns,
            f"--resource-version={rv_cur}",
            "--replicas=5",
        )
        expect_negative_exit(r_rv_stale.returncode, "scale --resource-version stale")
        expect(
            "resource version" in r_rv_stale.stderr.lower() or "modified" in r_rv_stale.stderr.lower(),
            f"unexpected stale RV error: {r_rv_stale.stderr!r}",
        )

        # Direct PUT /scale with stale resourceVersion must return HTTP 409 Conflict.
        stale_payload = json.dumps(
            {
                "apiVersion": "autoscaling/v1",
                "kind": "Scale",
                "metadata": {
                    "name": "scalable",
                    "namespace": self.ns,
                    "resourceVersion": rv_cur,
                },
                "spec": {"replicas": 6},
            }
        ).encode("utf-8")
        client = KubeClient(self.kubectl, self.server.kubeconfig, self.workdir, env=self._env())
        r_409 = client.request(
            "PUT",
            scale_path,
            headers={"Content-Type": "application/json"},
            body=stale_payload,
        )
        expect(
            (r_409.data or {}).get("status") == 409,
            f"expected HTTP 409 Conflict on stale PUT /scale, got: {r_409.data}",
        )

        # 4. `--dry-run=server` does not mutate replicas.
        r_dry = self.run_kubectl(
            "scale", "deployment/scalable", "-n", self.ns, "--replicas=7", "--dry-run=server"
        )
        expect(r_dry.returncode == 0 and "scaled (server dry run)" in r_dry.stdout, r_dry.stdout + r_dry.stderr)
        sc_after_dry = self._get_json("get", "deployment", "scalable", "-n", self.ns, "--subresource=scale")
        expect(sc_after_dry["spec"]["replicas"] == 2, sc_after_dry)

        # 5. Scale to 0 -> all pods removed cleanly.
        r_zero = self.run_kubectl("scale", "deployment/scalable", "-n", self.ns, "--replicas=0")
        expect(r_zero.returncode == 0 and "scaled" in r_zero.stdout, r_zero.stdout + r_zero.stderr)

        def _pods_zero():
            rp = self.run_kubectl("get", "pods", "-n", self.ns, "-l", "app=scalable", "-o", "name")
            return rp.returncode == 0 and rp.stdout.strip() == "", rp.stdout + rp.stderr

        _poll_until("scalable pods scaled to 0", _pods_zero, timeout=30.0)
        return "scale via /scale (up/down, --current-replicas, --resource-version, dry-run, scale=0) OK"

    def test_04_events_watch_cohabitation_and_describe(self) -> str:
        # 1. ConfigMap + events.k8s.io/v1 <-> core/v1 cohabitation + `events --watch`.
        r_cm = self.run_kubectl("create", "-n", self.ns, "-f", "-", "-o", "json", stdin=_cm("ev-cm", {"k": "v"}))
        expect(r_cm.returncode == 0, r_cm.stderr)
        cm_uid = json.loads(r_cm.stdout)["metadata"]["uid"]

        r_ev1 = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            stdin=_events_v1(
                "ev-cm.one",
                ns=self.ns,
                kind="ConfigMap",
                target_name="ev-cm",
                target_uid=cm_uid,
                reason="CustomWatchOne",
                note="initial watch event",
            ),
        )
        expect(r_ev1.returncode == 0 and "event.events.k8s.io/ev-cm.one created" in r_ev1.stdout, r_ev1.stdout + r_ev1.stderr)

        r_ev_for = self.run_kubectl("events", "-n", self.ns, "--for=configmap/ev-cm")
        expect(
            r_ev_for.returncode == 0 and "CustomWatchOne" in r_ev_for.stdout and "initial watch event" in r_ev_for.stdout,
            r_ev_for.stdout + r_ev_for.stderr,
        )

        # Core/v1 view sees the exact same event via fieldSelector.
        r_core = self._get_json("get", "events", "-n", self.ns, "--field-selector=involvedObject.name=ev-cm")
        expect(len(r_core["items"]) == 1, r_core)
        expect(
            r_core["items"][0]["reason"] == "CustomWatchOne"
            and r_core["items"][0]["message"] == "initial watch event",
            r_core["items"][0],
        )

        r_warn = self.run_kubectl("events", "-n", self.ns, "--for=configmap/ev-cm", "--types=Warning")
        expect(r_warn.returncode == 0 and "No events found" in r_warn.stderr, r_warn.stdout + r_warn.stderr)

        # Live `kubectl events --watch --for=configmap/ev-cm` streams initial + newly created events.
        with self.start_watch("events", "-n", self.ns, "--watch", "--for=configmap/ev-cm") as w_cm:
            w_cm.wait_for("CustomWatchOne", timeout=15.0)
            r_ev2 = self.run_kubectl(
                "create",
                "-n",
                self.ns,
                "-f",
                "-",
                stdin=_events_v1(
                    "ev-cm.two",
                    ns=self.ns,
                    kind="ConfigMap",
                    target_name="ev-cm",
                    target_uid=cm_uid,
                    reason="CustomWatchTwo",
                    note="streamed watch event",
                ),
            )
            expect(r_ev2.returncode == 0, r_ev2.stderr)
            out_cm = w_cm.wait_for("CustomWatchTwo", timeout=15.0)
            expect("CustomWatchOne" in out_cm and "CustomWatchTwo" in out_cm, out_cm)

        # 2. Live `kubectl events --watch` started BEFORE creating `Deployment/ev-dep`
        # so real controller-emitted (`ScalingReplicaSet`, `SuccessfulCreate`) AND
        # Pod lifecycle (`Scheduled`, `Pulled`, `Created`, `Started`) events genuinely
        # stream live post-watch-start.
        with self.start_watch("events", "-n", self.ns, "--watch") as w_live:
            # Wait for an already-persisted ConfigMap event to prove initial LIST
            # completed and the live watch stream is active before creating ev-dep.
            pre_out = w_live.wait_for("CustomWatchOne", timeout=15.0)
            expect(
                "ev-dep" not in pre_out,
                f"unexpected pre-existing ev-dep event before creation: {pre_out!r}",
            )

            r_dep = self.run_kubectl(
                "create", "-n", self.ns, "-f", "-", stdin=_deployment("ev-dep", replicas=1, image=IMG_V1)
            )
            expect(r_dep.returncode == 0, r_dep.stderr)

            def _has_ev_dep_live_events(text: str) -> bool:
                lines = text.splitlines()
                has_scale = any(
                    "Deployment/ev-dep" in ln and "ScalingReplicaSet" in ln and "Scaled up replica set" in ln
                    for ln in lines
                )
                has_rs_create = any(
                    "ReplicaSet/ev-dep-" in ln and "SuccessfulCreate" in ln and "Created pod:" in ln
                    for ln in lines
                )
                pod_lines = [ln for ln in lines if "Pod/ev-dep-" in ln]
                has_pod_events = all(
                    any(reason in ln for ln in pod_lines)
                    for reason in ("Scheduled", "Pulled", "Created", "Started")
                )
                return has_scale and has_rs_create and has_pod_events

            out_live = w_live.wait_for_predicate(
                "live post-watch-start ev-dep Deployment/ReplicaSet/Pod events",
                _has_ev_dep_live_events,
                timeout=25.0,
            )

        r_stat = self.run_kubectl("rollout", "status", "deployment/ev-dep", "-n", self.ns, "--timeout=60s", timeout=65)
        expect(r_stat.returncode == 0, r_stat.stdout + r_stat.stderr)

        pods = self._get_json("get", "pods", "-n", self.ns, "-l", "app=ev-dep")["items"]
        expect(len(pods) == 1, f"expected 1 pod for ev-dep, got {len(pods)}")
        pod_name = pods[0]["metadata"]["name"]
        pod_live_lines = [ln for ln in out_live.splitlines() if f"Pod/{pod_name}" in ln]
        expect(
            all(any(reason in ln for ln in pod_live_lines) for reason in ("Scheduled", "Pulled", "Created", "Started")),
            f"live post-watch-start stream missing Pod/{pod_name} lifecycle events: {pod_live_lines!r}",
        )

        # 3. Verify `kubectl events --for=pod/<pod>` shows scheduler + kubelet events.
        def _pod_events_ok():
            r = self.run_kubectl("events", "-n", self.ns, f"--for=pod/{pod_name}")
            ok = r.returncode == 0 and all(k in r.stdout for k in ("Scheduled", "Pulled", "Created", "Started"))
            return ok, r.stdout + r.stderr

        _poll_until(f"scheduler+kubelet events for pod/{pod_name}", _pod_events_ok, timeout=20.0)

        # 4. Verify `kubectl describe` renders Events section for ConfigMap, Deployment, and Pod.
        r_dcm = self.run_kubectl("describe", "configmap", "ev-cm", "-n", self.ns)
        expect(
            r_dcm.returncode == 0
            and "Events:" in r_dcm.stdout
            and "CustomWatchOne" in r_dcm.stdout
            and "CustomWatchTwo" in r_dcm.stdout,
            r_dcm.stdout + r_dcm.stderr,
        )

        r_ddep = self.run_kubectl("describe", "deployment", "ev-dep", "-n", self.ns)
        expect(
            r_ddep.returncode == 0
            and "Events:" in r_ddep.stdout
            and "ScalingReplicaSet" in r_ddep.stdout,
            r_ddep.stdout + r_ddep.stderr,
        )

        r_dpod = self.run_kubectl("describe", "pod", pod_name, "-n", self.ns)
        expect(
            r_dpod.returncode == 0
            and "Events:" in r_dpod.stdout
            and all(k in r_dpod.stdout for k in ("Scheduled", "Pulled", "Created", "Started")),
            r_dpod.stdout + r_dpod.stderr,
        )
        return "events --watch (ConfigMap + live Deployment) + events.k8s.io/v1<->v1 + describe (CM/Deploy/Pod) OK"

    def run_all(self) -> bool:
        tests = [
            ("rollout-status-history-undo-and-restart", self.test_01_rollout_status_history_undo_and_restart),
            ("rollout-pause-and-resume", self.test_02_rollout_pause_and_resume),
            ("scale-subresource-preconditions-and-zero", self.test_03_scale_subresource_preconditions_and_zero),
            ("events-watch-cohabitation-and-describe", self.test_04_events_watch_cohabitation_and_describe),
        ]
        for name, fn in tests:
            self.check(name, fn)
        return self.failed == 0


def _phase1_rollout_scale_events_group(slots: list[str]):
    """Return a Phase-1 view of `GROUPS["rollout-scale-events"]` (40 built-in
    steps; excludes only the 6 Phase-2 CRD steps) and cross-check the pinned
    expected step IDs & RCs against the checked-in `full-cluster` golden
    transcripts."""
    golden_rcs: dict[str, int] | None = None
    for slot in slots:
        golden_path = GOLDEN_DIR / f"kubectl-{slot}.json"
        expect(golden_path.is_file(), f"missing pinned golden transcript: {golden_path}")
        golden = json.loads(golden_path.read_text())
        expect(golden.get("status") == "PASS", f"golden {golden_path.name} status={golden.get('status')!r}")
        steps = golden.get("steps") or []
        slot_ids = frozenset(str(s.get("id", "")) for s in steps)
        expect(
            slot_ids == (EXPECTED_ROLLOUT_SCALE_EVENTS_STEP_IDS | PHASE2_CRD_STEP_IDS),
            f"golden {golden_path.name} drifted from pinned 46-step baseline: "
            f"missing={sorted((EXPECTED_ROLLOUT_SCALE_EVENTS_STEP_IDS | PHASE2_CRD_STEP_IDS) - slot_ids)} "
            f"extra={sorted(slot_ids - (EXPECTED_ROLLOUT_SCALE_EVENTS_STEP_IDS | PHASE2_CRD_STEP_IDS))}",
        )
        slot_rcs = {
            str(s["id"]): int(s["rc"])
            for s in steps
            if str(s.get("id", "")) in EXPECTED_ROLLOUT_SCALE_EVENTS_STEP_IDS
        }
        if golden_rcs is None:
            golden_rcs = slot_rcs
        else:
            expect(
                slot_rcs == golden_rcs,
                f"pinned golden {golden_path.name} rc map differs across slots: {slot_rcs} vs {golden_rcs}",
            )

    if golden_rcs is None:
        raise AssertionError("no kubectl slots selected for rollout-scale-events baseline")

    base = GROUPS["rollout-scale-events"]
    all_steps = base.build()
    all_ids = [s.id for s in all_steps]
    seen_ids = frozenset(all_ids)
    expect(
        len(all_ids) == len(seen_ids),
        f"GROUPS['rollout-scale-events'] has duplicate step IDs: {len(all_ids)} steps vs {len(seen_ids)} unique",
    )
    expect(
        seen_ids == (EXPECTED_ROLLOUT_SCALE_EVENTS_STEP_IDS | PHASE2_CRD_STEP_IDS),
        f"GROUPS['rollout-scale-events'].build() drifted from 46-step golden baseline: "
        f"missing={sorted((EXPECTED_ROLLOUT_SCALE_EVENTS_STEP_IDS | PHASE2_CRD_STEP_IDS) - seen_ids)} "
        f"extra={sorted(seen_ids - (EXPECTED_ROLLOUT_SCALE_EVENTS_STEP_IDS | PHASE2_CRD_STEP_IDS))}",
    )
    phase1_steps = [s for s in all_steps if s.id not in PHASE2_CRD_STEP_IDS]
    expect(
        frozenset(s.id for s in phase1_steps) == EXPECTED_ROLLOUT_SCALE_EVENTS_STEP_IDS,
        "phase-1 filtered step set mismatch",
    )
    bg_stop_ids = frozenset(s.id for s in phase1_steps if getattr(s, "kind", "") == "bg_stop")
    group = dataclasses.replace(base, build=lambda: phase1_steps, uses_crd=False)
    return group, EXPECTED_ROLLOUT_SCALE_EVENTS_STEP_IDS, golden_rcs, bg_stop_ids


def run_registered_rollout_scale_events_group(
    server: HarnessServer,
    slots: list[str],
    bins: dict[str, tuple[str, Path]],
    versions: dict,
    workdir: Path,
    guard: SignalGuard,
    *,
    verbose: bool = False,
) -> tuple[int, int, list[str]]:
    """Execute the repository's registered `rollout-scale-events` capability
    group (`--profile full-cluster`, all 40 non-CRD built-in steps) against the
    live `HarnessServer` for every selected kubectl slot."""
    group, expected_step_ids, golden_rcs, bg_stop_ids = _phase1_rollout_scale_events_group(slots)
    skew_work = workdir / "skew-rse-work"
    skew_out = workdir / "skew-rse-out"
    skew_work.mkdir(parents=True, exist_ok=True)
    skew_out.mkdir(parents=True, exist_ok=True)

    aux_kubectl = bins[slots[0]][1]
    skew_bins = {f"kubectl@{s}": bins[s][1] for s in slots}
    skew_client = KubeClient(
        aux_kubectl,
        server.kubeconfig,
        skew_work,
        env=base_env(skew_work / "client-home"),
    )
    facts = _server_facts(aux_kubectl, server.kubeconfig, base_env(skew_work / "facts-home"))
    owner = RunOwner(skew_client)
    skew_args = argparse.Namespace(
        profile="full-cluster",
        helm_kubectl=slots[0],
        namespace="skew",
        workdir=skew_work,
        images={k: v for k, v in versions["images"].items() if k != "comment"},
        verbose=verbose,
        keep_namespaces=False,
        reclaim_stale_namespaces=False,
        fail_fast=False,
        keep_workdir=False,
    )
    plan = [(group, slot) for slot in slots]
    print(
        f"==> [test-kubectl-rollout-scale-events] running registered skew-harness group '{group.name}' "
        f"(--profile full-cluster; {len(expected_step_ids)} built-in steps/slot, "
        f"{len(PHASE2_CRD_STEP_IDS)} Phase-2 CRD steps excluded)",
        flush=True,
    )
    results, interrupted = execute_plan(
        plan,
        skew_args,
        skew_bins,
        server.kubeconfig,
        skew_client,
        facts,
        versions,
        skew_out,
        owner,
        guard,
    )
    if interrupted is not None:
        raise interrupted

    summary = {
        "profile": "full-cluster",
        "server": {"version": facts.get("serverVersion")},
        "results": results,
        "overall": overall_status(results),
        **({"cleanup_errors": owner.errors} if owner.errors else {}),
    }
    print(render_table(summary), flush=True)

    passed = 0
    failed = 0
    failures: list[str] = []
    if len(results) != len(slots):
        failed += 1
        failures.append(f"skew-rollout-scale-events: expected {len(slots)} slot results, got {len(results)}")

    seen_clients: set[str] = set()
    for row in results:
        client_id = row["client"]
        seen_clients.add(client_id)
        ver = row["version"]
        skipped = int(row.get("skip", 0))
        transcript_path = skew_out / group.name / f"{client_id}.json"
        step_failures = 0
        passed_ids: set[str] = set()
        failed_ids: set[str] = set()
        skipped_ids: set[str] = set()
        if not transcript_path.is_file():
            step_failures += 1
            failures.append(f"{client_id} ({ver}) skew-rollout-scale-events missing transcript: {transcript_path}")
        else:
            transcript = json.loads(transcript_path.read_text())
            if transcript.get("error"):
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-rollout-scale-events prepare: {transcript['error']}")
            for step in transcript.get("steps", []):
                step_id = str(step.get("id", ""))
                status = step.get("status")
                if status == "pass":
                    step_rc = step.get("rc")
                    expected_rc = golden_rcs.get(step_id)
                    if step_id not in bg_stop_ids and expected_rc is not None and step_rc != expected_rc:
                        failed_ids.add(step_id)
                        step_failures += 1
                        err_snip = str(step.get("stderr") or "").strip().replace("\n", " | ")[:240]
                        detail = f"expected rc={expected_rc}, got rc={step_rc!r}"
                        if err_snip:
                            detail = f"{detail} [stderr: {err_snip}]"
                        failures.append(f"{client_id} ({ver}) skew-rollout-scale-events/{step_id}: {detail}")
                    elif step_id in passed_ids:
                        step_failures += 1
                        failures.append(f"{client_id} ({ver}) skew-rollout-scale-events/{step_id}: duplicate passing step")
                    else:
                        passed_ids.add(step_id)
                elif status == "fail":
                    failed_ids.add(step_id)
                    step_failures += 1
                    bad_checks = [
                        f"{c['check']} ({c.get('detail', '')})".strip()
                        for c in step.get("checks", [])
                        if not c.get("ok")
                    ]
                    err_snip = str(step.get("stderr") or "").strip().replace("\n", " | ")[:240]
                    detail = "; ".join(bad_checks) if bad_checks else "step failed"
                    if err_snip:
                        detail = f"{detail} [stderr: {err_snip}]"
                    failures.append(f"{client_id} ({ver}) skew-rollout-scale-events/{step_id}: {detail}")
                elif status == "skip":
                    skipped_ids.add(step_id)
                    step_failures += 1
                    reason = str(step.get("reason") or step.get("skip_reason") or "").strip()
                    suffix = f" ({reason})" if reason else ""
                    failures.append(f"{client_id} ({ver}) skew-rollout-scale-events/{step_id}: unexpectedly skipped{suffix}")
                else:
                    step_failures += 1
                    failures.append(f"{client_id} ({ver}) skew-rollout-scale-events/{step_id}: unexpected status {status!r}")
            unaccounted_missing = sorted(expected_step_ids - passed_ids - failed_ids - skipped_ids)
            if unaccounted_missing:
                step_failures += len(unaccounted_missing)
                failures.append(
                    f"{client_id} ({ver}) skew-rollout-scale-events missing expected step(s): {unaccounted_missing}"
                )
            unexpected_passed = sorted(passed_ids - expected_step_ids)
            if unexpected_passed:
                step_failures += len(unexpected_passed)
                failures.append(
                    f"{client_id} ({ver}) skew-rollout-scale-events unexpected step(s): {unexpected_passed}"
                )
        passed += len(passed_ids & expected_step_ids)
        if row.get("cleanup_errors"):
            for ce in row["cleanup_errors"]:
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-rollout-scale-events cleanup: {ce}")
        if skipped != 0 and not skipped_ids:
            step_failures += skipped
            failures.append(f"{client_id} ({ver}) skew-rollout-scale-events reported {skipped} skipped step(s)")
        if (
            row["status"] != "PASS"
            or skipped != 0
            or int(row["pass"]) != len(expected_step_ids)
            or passed_ids != expected_step_ids
        ):
            if step_failures == 0:
                step_failures = max(1, int(row["fail"]), skipped)
                failures.append(
                    f"{client_id} ({ver}) skew-rollout-scale-events status={row['status']} "
                    f"(pass={row['pass']}/{len(expected_step_ids)}, fail={row['fail']}, skip={skipped})"
                )
        failed += step_failures

    expected_clients = {f"kubectl-{s}" for s in slots}
    if seen_clients != expected_clients:
        failed += 1
        failures.append(
            f"skew-rollout-scale-events client set mismatch: expected={sorted(expected_clients)} got={sorted(seen_clients)}"
        )

    if summary["overall"] != "PASS" and failed == 0:
        failed += 1
        failures.append(f"skew-rollout-scale-events overall status={summary['overall']}")

    return passed, failed, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RustKube Phase-1 test-kubectl-rollout-scale-events gate")
    ap.add_argument("--harness-bin", required=True, help="Path to built rk-apiserver client_go_harness binary")
    ap.add_argument("--kubectl", help="Comma-separated kubectl minor slots (default: all pinned in versions.json)")
    ap.add_argument("--cache-dir", default=str(skew_install.default_cache_dir()), help="Pinned binary cache directory")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose output for registered skew-harness steps")
    args = ap.parse_args(argv)

    versions = skew_install.load_versions()
    slots = args.kubectl.split(",") if args.kubectl else list(versions["kubectl"])
    bad = [s for s in slots if s not in versions["kubectl"]]
    if bad:
        raise SystemExit(f"unknown kubectl slot(s) {bad}; pinned: {', '.join(versions['kubectl'])}")

    cache = Path(args.cache_dir)
    bins = {s: (versions["kubectl"][s]["version"], skew_install.resolve(cache, "kubectl", s)) for s in slots}

    total_pass = 0
    total_fail = 0
    all_failures: list[str] = []
    t0 = time.monotonic()

    with SignalGuard() as guard:
        try:
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-rse-") as td:
                workdir = Path(td)
                try:
                    with HarnessServer(Path(args.harness_bin), workdir, guard=guard) as server:
                        print(
                            f"==> [test-kubectl-rollout-scale-events] live rk-apiserver + rk-controller-manager "
                            f"ready at {server.url}",
                            flush=True,
                        )
                        for slot in slots:
                            ver, kbin = bins[slot]
                            print(
                                f"==> [test-kubectl-rollout-scale-events] testing kubectl {slot} ({ver})",
                                flush=True,
                            )
                            runner = Runner(server, slot, ver, kbin, workdir)
                            runner.run_all()
                            total_pass += runner.passed
                            total_fail += runner.failed
                            all_failures.extend(runner.failures)

                        skew_pass, skew_fail, skew_failures = run_registered_rollout_scale_events_group(
                            server,
                            slots,
                            bins,
                            versions,
                            workdir,
                            guard,
                            verbose=args.verbose,
                        )
                        total_pass += skew_pass
                        total_fail += skew_fail
                        all_failures.extend(skew_failures)
                except HarnessShutdownError as exc:
                    total_fail += 1
                    all_failures.append(str(exc))
        except Interrupted as exc:
            with guard.deferred():
                kill_children()
            print(
                f"test-kubectl-rollout-scale-events: interrupted by {signal.Signals(exc.signum).name}; "
                "harness process group cleaned up",
                file=sys.stderr,
                flush=True,
            )
            return exc.exit_code

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}" for s in slots)
    print(
        f"==> [test-kubectl-rollout-scale-events] summary: {total_pass} passed, {total_fail} failed ({elapsed}s) "
        f"[{tested}]"
    )
    if all_failures:
        print("FAILURES:", file=sys.stderr)
        for f in all_failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
