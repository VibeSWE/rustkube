#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-logs`: live unmodified `kubectl`
(v1.36 / v1.37 / v1.38 skew matrix) pod logs verification against live HTTPS
`rk-apiserver` proxying over mTLS to a live `rk-kubelet-streaming` CRI log
server (`--kubelet-log-dir` / `node_proxy`).

Executes BOTH:
  1. Targeted exit-criteria E2E tests across every selected pinned `kubectl`
     slot (`1.36`, `1.37`, `1.38`):
     - Basic logs, CRI `P`/`F` reassembly, multi-container `-c`, default
       container selection, direct `pods/{name}/log` missing-container `400`,
       unknown container error, `--all-containers`, `--all-containers --prefix`,
       and `-l` label selector.
     - `--tail=N` (`2` and `0`), `--limit-bytes=N` (line-aligned and mid-line),
       `--since=Ns`, `--since-time=<RFC3339>` (past and future, plus mutually
       exclusive `--since`+`--since-time` error), and `--timestamps` matching
       upstream Kubernetes `RFC3339NanoFixed`
       (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnn(Z|±HH:MM)`), preserving source timezone
       offsets while zero-padding fractional digits to 9 places.
     - `--previous` clean failure when no previous terminated container exists
       and exact previous-attempt log retrieval after container restart
       (`0.log` -> `1.log`), including `--previous --timestamps` and `--tail`.
     - Live `kubectl logs -f` streaming surviving multiple real CRI log file
       rotations (active `0.log` renamed -> `.0`/`.1` with trailing writes to
       the rotated fd + fresh inode creation) verifying every single line
       `1..400` + `END` arrives in exact order with ZERO gaps and ZERO
       duplicates, plus `--follow --tail=N`.
     - Error paths & RBAC: missing pod `404`, unscheduled Pending pod (`204`
       empty / `Waiting` timeout error), missing target node `404`, and RBAC
       `pods/log` `get` denial (`403`) vs grant (`200`).
  2. The repository's registered `GROUPS["logs"]` capability group
     (`--profile apiserver`) verbatim across every selected slot, verifying
     transcript presence, 0 unexpected skips, and an independent pinned
     expected step-ID set cross-checked against both the `control-plane` and
     `full-cluster` golden transcripts.
"""

from __future__ import annotations

import argparse
import datetime
import http.client
import json
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
GOLDEN_CONTROL_PLANE_LOGS_DIR = (
    SKEW_DIR / "golden" / "kube-apiserver-v1.37.3" / "control-plane" / "logs"
)
GOLDEN_FULL_CLUSTER_LOGS_DIR = (
    SKEW_DIR / "golden" / "k3s-v1.37.3" / "full-cluster" / "logs"
)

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
from skewharness.dsl import API, NODES  # noqa: E402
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
RFC3339_NANO_LINE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}(?:Z|[+-]\d{2}:\d{2}) .+$"
)

# Independently pinned step IDs from `GROUPS["logs"]` (30 total: 4 API-profile,
# 26 NODES-profile) cross-checked against both `GROUPS["logs"].build()` and the
# pinned golden transcripts so drift or unexpected skips always fail loudly.
EXPECTED_LOGS_APISERVER_STEP_IDS = frozenset(
    {
        "mk-pending",
        "logs-pending",
        "logs-not-found",
        "logs-bad-container",
    }
)
EXPECTED_LOGS_NODES_STEP_IDS = frozenset(
    {
        "mk-pod",
        "lp1-ready",
        "logs-container",
        "logs-default-container",
        "logs-tail",
        "logs-since",
        "logs-since-time",
        "logs-limit-bytes",
        "logs-timestamps",
        "logs-all-containers-prefix",
        "logs-selector",
        "logs-previous-none",
        "mk-restarter",
        "lp2-restarted",
        "logs-previous",
        "lp2-last-state",
        "mk-follow",
        "lp3-ready",
        "follow",
        "follow-wait",
        "follow-stop",
        "mk-rotate",
        "lp4-ready",
        "follow-rotate",
        "follow-rotate-wait",
        "follow-rotate-stop",
    }
)


def expect(cond: object, msg: object = "assertion failed") -> None:
    """Always-on check that cannot be stripped by `python3 -O` / `PYTHONOPTIMIZE`."""
    if not cond:
        raise AssertionError(str(msg))


def expect_fail(res: subprocess.CompletedProcess[str], context: str) -> None:
    """Strict negative exit check: requires a clean non-zero exit (`0 < rc < 124`),
    rejecting success (`0`), harness timeout (`124`), and signal deaths (`< 0` / `>= 128`)."""
    expect(
        0 < res.returncode < 124,
        f"{context}: expected clean failure (0 < rc < 124), got rc={res.returncode} "
        f"stdout={res.stdout!r} stderr={res.stderr!r}",
    )


def _fmt_rfc3339_nano(dt: datetime.datetime, nanos: int = 0) -> str:
    off = dt.utcoffset()
    if off is None or off == datetime.timedelta(0):
        utc = dt.astimezone(datetime.timezone.utc)
        return utc.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09d}Z"
    total_min = int(off.total_seconds() // 60)
    sign = "+" if total_min >= 0 else "-"
    hh, mm = divmod(abs(total_min), 60)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09d}{sign}{hh:02d}:{mm:02d}"


def _cri_line(ts: str, msg: str, *, stream: str = "stdout", tag: str = "F") -> str:
    return f"{ts} {stream} {tag} {msg}\n"


def _query(target: str) -> dict[str, list[str]]:
    return parse_qs(urlsplit(target).query, keep_blank_values=True)


class HarnessServer:
    """Manages a live `rk-apiserver` (`client_go_harness`) subprocess with
    real mTLS authn, RBAC authz, built-in admission, and a live mTLS
    `rk-kubelet-streaming` CRI log backend wired through `node_proxy`."""

    def __init__(
        self,
        binary: Path,
        workdir: Path,
        guard: SignalGuard,
        *,
        node_name: str = "worker-1",
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT_S,
    ) -> None:
        self.binary = binary
        self.workdir = workdir
        self.guard = guard
        self.node_name = node_name
        self.startup_timeout = startup_timeout
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.readonly_kubeconfig = workdir / "reader.kubeconfig"
        self.kubelet_log_dir = workdir / "kubelet-pods-logs"
        self.kubelet_log_dir.mkdir(parents=True, exist_ok=True)
        self.proc: subprocess.Popen[bytes] | None = None
        self.pgid: int | None = None
        self.url = ""
        self.admin_url = ""
        self.kubelet_url = ""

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

    def _cleanup(self, *, graceful: bool) -> None:
        shutdown_error: str | None = None
        with self.guard.deferred():
            proc = self.proc
            pgid = self.pgid
            if proc is None:
                return
            try:
                if graceful and self.guard.received is None:
                    if proc.poll() is not None:
                        shutdown_error = (
                            f"harness exited prematurely before /shutdown "
                            f"(returncode={proc.returncode})"
                        )
                    elif not self.admin_url:
                        shutdown_error = "harness admin_url missing during graceful shutdown"
                    else:
                        try:
                            self.admin_request("POST", "/shutdown")
                            rc = proc.wait(timeout=10)
                            if rc != 0:
                                shutdown_error = (
                                    f"harness exited non-zero after /shutdown (returncode={rc})"
                                )
                        except Exception as exc:  # noqa: BLE001 - still hard-kill below
                            shutdown_error = f"graceful harness /shutdown failed: {exc}"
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
                if shutdown_error is not None:
                    stderr = self._drain_stderr(proc)
                    if stderr:
                        shutdown_error = f"{shutdown_error} (stderr={stderr!r})"
            finally:
                for pipe in (proc.stdout, proc.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError:
                            pass
                self.proc = None
                self.pgid = None
        if shutdown_error is not None and self.guard.received is None:
            raise RuntimeError(shutdown_error)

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
                        "--enable-node-proxy",
                        "--kubelet-log-dir",
                        str(self.kubelet_log_dir),
                        "--kubelet-node-name",
                        self.node_name,
                        "--kubelet-log-poll-ms",
                        "20",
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
            if (
                not isinstance(info, dict)
                or not info.get("url")
                or not info.get("admin_url")
                or not info.get("kubelet_url")
            ):
                raise RuntimeError(f"malformed READY payload: {info!r}")
            self.url = str(info["url"])
            self.admin_url = str(info["admin_url"])
            self.kubelet_url = str(info["kubelet_url"])
            return self
        except BaseException:
            self._cleanup(graceful=False)
            raise

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._cleanup(graceful=exc_type is None and self.guard.received is None)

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

    def sync_rbac(self) -> dict:
        data = self.admin_request("POST", "/rbac/sync")
        expect(isinstance(data, dict), f"expected rbac sync dict, got {type(data).__name__}")
        return data


class BgKubectl:
    """Managed background `kubectl` process in its own session, registered with
    `skewharness.util` so SIGTERM/SIGINT never leaks a process group."""

    def __init__(
        self,
        cmd: list[str],
        env: dict[str, str],
        cwd: Path,
        out_file: Path,
        err_file: Path,
    ) -> None:
        self.cmd = cmd
        self.env = env
        self.cwd = cwd
        self.out_file = out_file
        self.err_file = err_file
        self.proc: subprocess.Popen[str] | None = None

    def __enter__(self) -> BgKubectl:
        with open(self.out_file, "w", encoding="utf-8") as so, open(
            self.err_file, "w", encoding="utf-8"
        ) as se:
            with defer_signals():
                p = subprocess.Popen(
                    self.cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=so,
                    stderr=se,
                    text=True,
                    env=self.env,
                    cwd=self.cwd,
                    start_new_session=True,
                )
                register_child(p, pgid=p.pid)
                self.proc = p
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()

    def stdout(self) -> str:
        return (
            self.out_file.read_text(encoding="utf-8", errors="replace")
            if self.out_file.exists()
            else ""
        )

    def stderr(self) -> str:
        return (
            self.err_file.read_text(encoding="utf-8", errors="replace")
            if self.err_file.exists()
            else ""
        )

    def wait_stdout(
        self,
        predicate,
        *,
        timeout: float = 20.0,
        desc: str = "stdout predicate",
    ) -> str:
        deadline = time.monotonic() + timeout
        while True:
            text = self.stdout()
            if predicate(text):
                return text
            if self.proc is not None and self.proc.poll() is not None:
                text = self.stdout()
                if predicate(text):
                    return text
                raise AssertionError(
                    f"background kubectl exited early (rc={self.proc.returncode}) before {desc}; "
                    f"stdout={text!r} stderr={self.stderr()!r}"
                )
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"timed out after {timeout:.1f}s waiting for {desc}; "
                    f"stdout_len={len(text)} tail={text[-300:]!r} stderr={self.stderr()!r}"
                )
            time.sleep(0.05)

    def stop(self, *, sig: int = signal.SIGINT, grace: float = 5.0) -> tuple[int | None, str, str]:
        with defer_signals():
            p = self.proc
            if p is None:
                return None, self.stdout(), self.stderr()
            try:
                if p.poll() is None:
                    kill_process_group(p, sig)
                    try:
                        p.wait(timeout=grace)
                    except subprocess.TimeoutExpired:
                        kill_process_group(p, signal.SIGKILL)
                        p.wait(timeout=5)
                kill_process_group(p, signal.SIGKILL)
                if p.poll() is None:
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                rc = p.returncode
            finally:
                unregister_child(p)
                self.proc = None
        return rc, self.stdout(), self.stderr()


def _pod_manifest(
    name: str,
    containers: list[str],
    *,
    node_name: str | None = None,
    labels: dict[str, str] | None = None,
    restart_policy: str = "Always",
) -> dict:
    spec: dict = {
        "restartPolicy": restart_policy,
        "containers": [
            {"name": c, "image": "registry.k8s.io/pause:3.10.1"} for c in containers
        ],
    }
    if node_name is not None:
        spec["nodeName"] = node_name
    meta: dict = {"name": name}
    if labels:
        meta["labels"] = labels
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": meta,
        "spec": spec,
    }


class Runner:
    """Executes targeted `kubectl logs` E2E tests against live HTTPS
    `rk-apiserver` -> mTLS `rk-kubelet-streaming` for one pinned kubectl slot."""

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
        self.ns = f"logs-{self.slug}"
        self.workdir = workdir / f"kubectl-{slot}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.shared_cache = self.workdir / "disco-cache"
        self.shared_cache.mkdir(parents=True, exist_ok=True)
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []

    def _env(
        self,
        *,
        kubeconfig: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> dict[str, str]:
        home = self.workdir / "admin-home"
        home.mkdir(parents=True, exist_ok=True)
        tmp = self.workdir / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": f"{self.kubectl.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "TMPDIR": str(tmp),
            "KUBECONFIG": str(kubeconfig or self.server.kubeconfig),
        }
        if extra_env:
            env.update(extra_env)
        return env

    def run_kubectl(
        self,
        *args: str,
        stdin: str | dict | None = None,
        kubeconfig: Path | None = None,
        extra_env: dict[str, str] | None = None,
        timeout: float = 30,
    ) -> subprocess.CompletedProcess[str]:
        kc = kubeconfig or self.server.kubeconfig
        cmd = [
            str(self.kubectl),
            f"--kubeconfig={kc}",
            f"--cache-dir={self.shared_cache}",
            *args,
        ]
        if stdin is None:
            input_text = None
        elif isinstance(stdin, str):
            input_text = stdin
        else:
            input_text = json.dumps(stdin)
        rc, out, err = run_in_group(
            cmd, input_text, timeout, self._env(kubeconfig=kc, extra_env=extra_env), self.workdir
        )
        if rc is None:
            return subprocess.CompletedProcess(
                cmd, 124, out, err + f"\n<timed out after {timeout}s>"
            )
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def start_bg_kubectl(self, name: str, *args: str) -> BgKubectl:
        cmd = [
            str(self.kubectl),
            f"--kubeconfig={self.server.kubeconfig}",
            f"--cache-dir={self.shared_cache}",
            *args,
        ]
        out_file = self.workdir / f"bg-{name}.out"
        err_file = self.workdir / f"bg-{name}.err"
        return BgKubectl(cmd, self._env(), self.workdir, out_file, err_file)

    def _expect_log_request(
        self,
        reqs: list[dict],
        pod_name: str,
        *,
        statuses: tuple[int, ...] = (200,),
        query_has: dict[str, str] | None = None,
        context: str = "",
    ) -> dict:
        want_path = f"/api/v1/namespaces/{self.ns}/pods/{pod_name}/log"
        matches: list[dict] = []
        for q in reqs:
            if q.get("method") != "GET":
                continue
            target = str(q.get("target") or "")
            if urlsplit(target).path != want_path:
                continue
            if q.get("status") not in statuses:
                continue
            qs = _query(target)
            if query_has:
                ok = True
                for k_name, v_want in query_has.items():
                    if v_want not in qs.get(k_name, []):
                        ok = False
                        break
                if not ok:
                    continue
            matches.append(q)
        prefix = f"{context}: " if context else ""
        expect(
            bool(matches),
            f"{prefix}expected GET {want_path} (statuses={statuses}, query_has={query_has!r}), "
            f"got: {reqs}",
        )
        return matches[-1]

    def _ensure_namespace(self) -> None:
        r = self.run_kubectl("create", "namespace", self.ns)
        expect(r.returncode == 0, f"create namespace {self.ns}: {r.stderr}")
        r_sa = self.run_kubectl("create", "serviceaccount", "default", "-n", self.ns)
        expect(r_sa.returncode == 0, f"create default SA in {self.ns}: {r_sa.stderr}")

    def _create_pod(
        self,
        name: str,
        containers: list[str],
        *,
        node_name: str | None = None,
        labels: dict[str, str] | None = None,
        phase: str | None = "Running",
        waiting_reason: str | None = None,
    ) -> dict:
        manifest = _pod_manifest(name, containers, node_name=node_name, labels=labels)
        r = self.run_kubectl("create", "-n", self.ns, "-f", "-", "-o", "json", stdin=manifest)
        expect(r.returncode == 0, f"create pod {name}: {r.stderr}")
        doc = json.loads(r.stdout)
        if phase is not None:
            now_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            c_statuses = []
            for c in containers:
                if waiting_reason is not None:
                    state = {"waiting": {"reason": waiting_reason}}
                    ready = False
                else:
                    state = {"running": {"startedAt": now_s}}
                    ready = True
                c_statuses.append(
                    {
                        "name": c,
                        "ready": ready,
                        "restartCount": 0,
                        "image": "registry.k8s.io/pause:3.10.1",
                        "state": state,
                    }
                )
            doc["status"] = {
                "phase": phase,
                "conditions": [
                    {
                        "type": "Ready",
                        "status": "True" if waiting_reason is None else "False",
                    }
                ],
                "containerStatuses": c_statuses,
            }
            ru = self.run_kubectl(
                "replace",
                "--subresource=status",
                "-n",
                self.ns,
                "-f",
                "-",
                "-o",
                "json",
                stdin=doc,
            )
            expect(ru.returncode == 0, f"update pod {name} status: {ru.stderr}")
            doc = json.loads(ru.stdout)
        return doc

    def _cri_log_path(self, pod_doc: dict, container: str, attempt: int = 0) -> Path:
        uid = pod_doc["metadata"]["uid"]
        name = pod_doc["metadata"]["name"]
        cdir = self.server.kubelet_log_dir / f"{self.ns}_{name}_{uid}" / container
        cdir.mkdir(parents=True, exist_ok=True)
        return cdir / f"{attempt}.log"

    def check(self, name: str, fn) -> None:
        try:
            detail = fn()
            self.passed += 1
            print(f"  [PASS] kubectl {self.slot} ({self.version}) :: {name} — {detail}", flush=True)
        except Exception as exc:  # noqa: BLE001
            self.failed += 1
            msg = f"kubectl {self.slot} ({self.version}) :: {name}: {exc}"
            self.failures.append(msg)
            print(f"  [FAIL] {msg}", flush=True)

    # ------------------------------------------------------------------
    # Targeted test cases
    # ------------------------------------------------------------------

    def test_01_basic_and_multi_container(self) -> str:
        # 1. Single-container pod with stdout F, stderr F, and P+F partial reassembly.
        p_single = self._create_pod("pod-single", ["app"], node_name=self.server.node_name)
        now = datetime.datetime.now(datetime.timezone.utc)
        log0 = self._cri_log_path(p_single, "app", 0)
        log0.write_text(
            "".join(
                [
                    _cri_line(_fmt_rfc3339_nano(now, 100), "single-1", stream="stdout", tag="F"),
                    _cri_line(_fmt_rfc3339_nano(now, 200), "single-2", stream="stderr", tag="F"),
                    _cri_line(_fmt_rfc3339_nano(now, 300), "part-a-", stream="stdout", tag="P"),
                    _cri_line(_fmt_rfc3339_nano(now, 400), "part-b", stream="stdout", tag="F"),
                ]
            ),
            encoding="utf-8",
        )

        self.server.clear_requests()
        r = self.run_kubectl("logs", "pod-single", "-n", self.ns)
        expect(r.returncode == 0, f"basic logs failed: {r.stderr}")
        expect(
            r.stdout.splitlines() == ["single-1", "single-2", "part-a-part-b"],
            f"unexpected basic logs stdout: {r.stdout!r}",
        )
        self._expect_log_request(self.server.get_requests(), "pod-single", context="basic logs")

        # 2. Multi-container pod: -c, default container, raw missing-container 400,
        #    unknown container, --all-containers, --prefix, and -l label selector.
        lbl_val = f"multi-{self.slug}"
        p_multi = self._create_pod(
            "pod-multi",
            ["c1", "c2"],
            node_name=self.server.node_name,
            labels={"app": lbl_val},
        )
        self._cri_log_path(p_multi, "c1", 0).write_text(
            "".join(
                _cri_line(_fmt_rfc3339_nano(now, i * 1000), f"c1-line-{i}")
                for i in range(1, 6)
            ),
            encoding="utf-8",
        )
        self._cri_log_path(p_multi, "c2", 0).write_text(
            "".join(
                [
                    _cri_line(_fmt_rfc3339_nano(now, 1000), "c2-only-1"),
                    _cri_line(_fmt_rfc3339_nano(now, 2000), "c2-only-2"),
                ]
            ),
            encoding="utf-8",
        )

        # Explicit -c c1 & -c c2
        r_c1 = self.run_kubectl("logs", "pod-multi", "-n", self.ns, "-c", "c1")
        expect(r_c1.returncode == 0, r_c1.stderr)
        expect(
            r_c1.stdout.splitlines() == [f"c1-line-{i}" for i in range(1, 6)],
            f"unexpected -c c1 stdout: {r_c1.stdout!r}",
        )
        r_c2 = self.run_kubectl("logs", "pod-multi", "-n", self.ns, "-c", "c2")
        expect(r_c2.returncode == 0, r_c2.stderr)
        expect(
            r_c2.stdout.splitlines() == ["c2-only-1", "c2-only-2"],
            f"unexpected -c c2 stdout: {r_c2.stdout!r}",
        )

        # Default container when -c omitted on multi-container pod (kubectl defaults to c1)
        r_def = self.run_kubectl("logs", "pod-multi", "-n", self.ns)
        expect(r_def.returncode == 0, r_def.stderr)
        expect(
            'Defaulted container "c1" out of: c1, c2' in r_def.stderr,
            f"expected defaulted container notice in stderr, got: {r_def.stderr!r}",
        )
        expect(
            r_def.stdout.splitlines() == [f"c1-line-{i}" for i in range(1, 6)],
            f"unexpected defaulted container stdout: {r_def.stdout!r}",
        )

        # Direct apiserver request omitting ?container= on multi-container pod -> 400 BadRequest
        self.server.clear_requests()
        r_raw_ambig = self.run_kubectl(
            "get", "--raw", f"/api/v1/namespaces/{self.ns}/pods/pod-multi/log"
        )
        expect_fail(r_raw_ambig, "multi-container raw pod log without container")
        expect(
            "container name must be specified" in r_raw_ambig.stderr.lower(),
            f"unexpected stderr for ambiguous container: {r_raw_ambig.stderr!r}",
        )
        self._expect_log_request(
            self.server.get_requests(),
            "pod-multi",
            statuses=(400,),
            context="ambiguous container 400",
        )

        # Unknown container -c nope -> clean failure
        r_bad_c = self.run_kubectl("logs", "pod-multi", "-n", self.ns, "-c", "nope")
        expect_fail(r_bad_c, "unknown container -c nope")
        expect("nope" in r_bad_c.stderr, f"expected 'nope' in stderr: {r_bad_c.stderr!r}")

        # --all-containers
        r_all = self.run_kubectl("logs", "pod-multi", "-n", self.ns, "--all-containers")
        expect(r_all.returncode == 0, r_all.stderr)
        expect(
            sorted(r_all.stdout.splitlines())
            == sorted([f"c1-line-{i}" for i in range(1, 6)] + ["c2-only-1", "c2-only-2"]),
            f"unexpected --all-containers output: {r_all.stdout!r}",
        )

        # --all-containers --prefix
        r_pref = self.run_kubectl(
            "logs", "pod-multi", "-n", self.ns, "--all-containers", "--prefix"
        )
        expect(r_pref.returncode == 0, r_pref.stderr)
        want_pref = sorted(
            [f"[pod/pod-multi/c1] c1-line-{i}" for i in range(1, 6)]
            + ["[pod/pod-multi/c2] c2-only-1", "[pod/pod-multi/c2] c2-only-2"]
        )
        expect(
            sorted(r_pref.stdout.splitlines()) == want_pref,
            f"unexpected --all-containers --prefix output: {r_pref.stdout!r}",
        )

        # Label selector -l app=... -c c2
        r_sel = self.run_kubectl("logs", "-n", self.ns, "-l", f"app={lbl_val}", "-c", "c2")
        expect(r_sel.returncode == 0, r_sel.stderr)
        expect(
            r_sel.stdout.splitlines() == ["c2-only-1", "c2-only-2"],
            f"unexpected selector logs: {r_sel.stdout!r}",
        )
        return "single + P/F reassembly + -c + default + raw 400 + bad -c + --all-containers/--prefix + -l OK"

    def test_02_tail_limit_since_and_timestamps(self) -> str:
        p = self._create_pod("pod-opts", ["app"], node_name=self.server.node_name)
        now = datetime.datetime.now(datetime.timezone.utc)
        t_old_1 = now - datetime.timedelta(hours=2, seconds=2)
        t_old_2 = now - datetime.timedelta(hours=2, seconds=1)
        t_cutoff = now - datetime.timedelta(seconds=30)
        t_new_1 = now - datetime.timedelta(seconds=10)
        t_new_2 = now - datetime.timedelta(seconds=9)
        t_new_3 = now - datetime.timedelta(seconds=8)
        t_new_4 = now - datetime.timedelta(seconds=7)
        t_new_5 = now - datetime.timedelta(seconds=6)
        t_new_6 = now - datetime.timedelta(seconds=5)

        # Include full-nano, short-frac (.5Z), zero-frac (Z), positive (+02:00 / +05:00),
        # and negative (-05:30) offset CRI lines to verify upstream RFC3339NanoFixed
        # preserves source timezone offsets while filtering --since / --since-time by UTC!
        tz_plus5 = datetime.timezone(datetime.timedelta(hours=5))
        t_old_2_plus5 = t_old_2.astimezone(tz_plus5)
        ts_old_2 = t_old_2_plus5.strftime("%Y-%m-%dT%H:%M:%S+05:00")
        ts_new_1 = _fmt_rfc3339_nano(t_new_1, 123456789)
        ts_new_2 = t_new_2.strftime("%Y-%m-%dT%H:%M:%S.5Z")
        ts_new_3 = t_new_3.strftime("%Y-%m-%dT%H:%M:%SZ")
        tz_plus2 = datetime.timezone(datetime.timedelta(hours=2))
        t_new_4_plus2 = t_new_4.astimezone(tz_plus2)
        ts_new_4 = t_new_4_plus2.strftime("%Y-%m-%dT%H:%M:%S.123456+02:00")
        tz_minus530 = datetime.timezone(datetime.timedelta(hours=-5, minutes=-30))
        t_new_5_minus530 = t_new_5.astimezone(tz_minus530)
        ts_new_5 = t_new_5_minus530.strftime("%Y-%m-%dT%H:%M:%S.5-05:30")
        ts_new_6 = _fmt_rfc3339_nano(t_new_6, 42)

        self._cri_log_path(p, "app", 0).write_text(
            "".join(
                [
                    _cri_line(_fmt_rfc3339_nano(t_old_1, 0), "old-1"),
                    _cri_line(ts_old_2, "old-2"),
                    _cri_line(ts_new_1, "line-1"),
                    _cri_line(ts_new_2, "line-2"),
                    _cri_line(ts_new_3, "line-3"),
                    _cri_line(ts_new_4, "line-4"),
                    _cri_line(ts_new_5, "line-5"),
                    _cri_line(ts_new_6, "line-6"),
                ]
            ),
            encoding="utf-8",
        )

        # --tail=2
        self.server.clear_requests()
        r_t2 = self.run_kubectl("logs", "pod-opts", "-n", self.ns, "--tail=2")
        expect(r_t2.returncode == 0, r_t2.stderr)
        expect(r_t2.stdout.splitlines() == ["line-5", "line-6"], f"--tail=2 got: {r_t2.stdout!r}")
        self._expect_log_request(
            self.server.get_requests(), "pod-opts", query_has={"tailLines": "2"}, context="--tail=2"
        )

        # --tail=0
        self.server.clear_requests()
        r_t0 = self.run_kubectl("logs", "pod-opts", "-n", self.ns, "--tail=0")
        expect(r_t0.returncode == 0, r_t0.stderr)
        expect(r_t0.stdout == "", f"--tail=0 expected empty, got: {r_t0.stdout!r}")
        self._expect_log_request(
            self.server.get_requests(), "pod-opts", query_has={"tailLines": "0"}, context="--tail=0"
        )

        # --limit-bytes=6 ("old-1\n" is exactly 6 bytes) and --limit-bytes=4 ("old-")
        self.server.clear_requests()
        r_lb6 = self.run_kubectl("logs", "pod-opts", "-n", self.ns, "--limit-bytes=6")
        expect(r_lb6.returncode == 0, r_lb6.stderr)
        expect(r_lb6.stdout == "old-1\n", f"--limit-bytes=6 got: {r_lb6.stdout!r}")
        self._expect_log_request(
            self.server.get_requests(),
            "pod-opts",
            query_has={"limitBytes": "6"},
            context="--limit-bytes=6",
        )

        r_lb4 = self.run_kubectl("logs", "pod-opts", "-n", self.ns, "--limit-bytes=4")
        expect(r_lb4.returncode == 0, r_lb4.stderr)
        expect(r_lb4.stdout == "old-", f"--limit-bytes=4 got: {r_lb4.stdout!r}")

        # --since=60s excludes 2h-old lines (including old-2 with +05:00 local clock)
        self.server.clear_requests()
        r_since = self.run_kubectl("logs", "pod-opts", "-n", self.ns, "--since=60s")
        expect(r_since.returncode == 0, r_since.stderr)
        expect(
            r_since.stdout.splitlines() == [f"line-{i}" for i in range(1, 7)],
            f"--since=60s got: {r_since.stdout!r}",
        )
        self._expect_log_request(
            self.server.get_requests(),
            "pod-opts",
            query_has={"sinceSeconds": "60"},
            context="--since=60s",
        )

        # --since-time=<cutoff> excludes 2h-old lines (filtering by UTC epoch)
        cutoff_str = t_cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.server.clear_requests()
        r_st = self.run_kubectl("logs", "pod-opts", "-n", self.ns, f"--since-time={cutoff_str}")
        expect(r_st.returncode == 0, r_st.stderr)
        expect(
            r_st.stdout.splitlines() == [f"line-{i}" for i in range(1, 7)],
            f"--since-time got: {r_st.stdout!r}",
        )
        self._expect_log_request(
            self.server.get_requests(),
            "pod-opts",
            query_has={"sinceTime": cutoff_str},
            context="--since-time",
        )

        # --since-time in future -> empty
        r_fut = self.run_kubectl(
            "logs", "pod-opts", "-n", self.ns, "--since-time=2099-01-01T00:00:00Z"
        )
        expect(r_fut.returncode == 0 and r_fut.stdout == "", f"future --since-time: {r_fut.stdout!r}")

        # Mutually exclusive --since + --since-time -> clean failure
        r_both = self.run_kubectl(
            "logs",
            "pod-opts",
            "-n",
            self.ns,
            "--since=60s",
            f"--since-time={cutoff_str}",
        )
        expect_fail(r_both, "--since + --since-time conflict")

        # --timestamps -> exact upstream Kubernetes RFC3339NanoFixed format on EVERY line
        self.server.clear_requests()
        r_ts = self.run_kubectl("logs", "pod-opts", "-n", self.ns, "--timestamps")
        expect(r_ts.returncode == 0, r_ts.stderr)
        ts_lines = r_ts.stdout.splitlines()
        expect(len(ts_lines) == 8, f"expected 8 timestamped lines, got {len(ts_lines)}: {ts_lines}")
        for ln in ts_lines:
            expect(
                RFC3339_NANO_LINE_RE.match(ln) is not None,
                f"timestamp line does not match RFC3339NanoFixed: {ln!r}",
            )
        # Verify exact RFC3339NanoFixed output: 9 zero-padded fractional digits
        # while preserving source timezone offsets (+05:00, Z, +02:00, -05:30).
        expect(
            ts_lines[1] == f"{_fmt_rfc3339_nano(t_old_2_plus5, 0)} old-2",
            f"old-2 +05:00 offset preservation mismatch: {ts_lines[1]!r}",
        )
        expect(
            ts_lines[2] == f"{ts_new_1} line-1",
            f"line-1 timestamp mismatch: {ts_lines[2]!r}",
        )
        expect(
            ts_lines[3] == f"{_fmt_rfc3339_nano(t_new_2, 500_000_000)} line-2",
            f"line-2 short-frac normalization mismatch: {ts_lines[3]!r}",
        )
        expect(
            ts_lines[4] == f"{_fmt_rfc3339_nano(t_new_3, 0)} line-3",
            f"line-3 zero-frac normalization mismatch: {ts_lines[4]!r}",
        )
        expect(
            ts_lines[5] == f"{_fmt_rfc3339_nano(t_new_4_plus2, 123_456_000)} line-4",
            f"line-4 +02:00 offset preservation mismatch: {ts_lines[5]!r}",
        )
        expect(
            ts_lines[6] == f"{_fmt_rfc3339_nano(t_new_5_minus530, 500_000_000)} line-5",
            f"line-5 -05:30 offset preservation mismatch: {ts_lines[6]!r}",
        )
        expect(
            ts_lines[7] == f"{ts_new_6} line-6",
            f"line-6 nano timestamp mismatch: {ts_lines[7]!r}",
        )
        self._expect_log_request(
            self.server.get_requests(),
            "pod-opts",
            query_has={"timestamps": "true"},
            context="--timestamps",
        )
        return "--tail=2/0 + --limit-bytes=6/4 + --since + --since-time + RFC3339NanoFixed --timestamps OK"

    def test_03_previous_before_and_after_restart(self) -> str:
        p = self._create_pod("pod-restart", ["app"], node_name=self.server.node_name)
        now = datetime.datetime.now(datetime.timezone.utc)
        self._cri_log_path(p, "app", 0).write_text(
            "".join(
                [
                    _cri_line(_fmt_rfc3339_nano(now, 10), "prev-run-1"),
                    _cri_line(_fmt_rfc3339_nano(now, 20), "prev-run-2"),
                    _cri_line(_fmt_rfc3339_nano(now, 30), "prev-exit-3"),
                ]
            ),
            encoding="utf-8",
        )

        # 1. Before restart: current logs work, --previous fails cleanly with upstream message.
        r_cur0 = self.run_kubectl("logs", "pod-restart", "-n", self.ns)
        expect(r_cur0.returncode == 0, r_cur0.stderr)
        expect(
            r_cur0.stdout.splitlines() == ["prev-run-1", "prev-run-2", "prev-exit-3"],
            f"initial logs mismatch: {r_cur0.stdout!r}",
        )

        self.server.clear_requests()
        r_prev0 = self.run_kubectl("logs", "pod-restart", "-n", self.ns, "--previous")
        expect_fail(r_prev0, "--previous with no prior container")
        expect(
            'previous terminated container "app" in pod "pod-restart" not found' in r_prev0.stderr,
            f"unexpected --previous-none stderr: {r_prev0.stderr!r}",
        )
        self._expect_log_request(
            self.server.get_requests(),
            "pod-restart",
            statuses=(400,),
            query_has={"previous": "true"},
            context="--previous-none 400",
        )

        # 2. Simulate container restart: create 1.log + update Pod status (restartCount=1, exitCode=3).
        now2 = datetime.datetime.now(datetime.timezone.utc)
        self._cri_log_path(p, "app", 1).write_text(
            "".join(
                [
                    _cri_line(_fmt_rfc3339_nano(now2, 100), "curr-run-1"),
                    _cri_line(_fmt_rfc3339_nano(now2, 200), "curr-run-2"),
                ]
            ),
            encoding="utf-8",
        )
        now_s = now2.strftime("%Y-%m-%dT%H:%M:%SZ")
        p["status"]["containerStatuses"] = [
            {
                "name": "app",
                "ready": True,
                "restartCount": 1,
                "image": "registry.k8s.io/pause:3.10.1",
                "state": {"running": {"startedAt": now_s}},
                "lastState": {"terminated": {"exitCode": 3, "reason": "Error"}},
            }
        ]
        ru = self.run_kubectl(
            "replace", "--subresource=status", "-n", self.ns, "-f", "-", stdin=p
        )
        expect(ru.returncode == 0, f"update pod-restart status: {ru.stderr}")

        # Current logs now return attempt 1 (1.log).
        r_cur1 = self.run_kubectl("logs", "pod-restart", "-n", self.ns)
        expect(r_cur1.returncode == 0, r_cur1.stderr)
        expect(
            r_cur1.stdout.splitlines() == ["curr-run-1", "curr-run-2"],
            f"post-restart current logs mismatch: {r_cur1.stdout!r}",
        )

        # --previous returns attempt 0 (0.log).
        self.server.clear_requests()
        r_prev1 = self.run_kubectl("logs", "pod-restart", "-n", self.ns, "--previous")
        expect(r_prev1.returncode == 0, r_prev1.stderr)
        expect(
            r_prev1.stdout.splitlines() == ["prev-run-1", "prev-run-2", "prev-exit-3"],
            f"post-restart --previous mismatch: {r_prev1.stdout!r}",
        )
        self._expect_log_request(
            self.server.get_requests(),
            "pod-restart",
            statuses=(200,),
            query_has={"previous": "true"},
            context="--previous 200",
        )

        # --previous --timestamps + --tail=1
        r_pts = self.run_kubectl(
            "logs", "pod-restart", "-n", self.ns, "--previous", "--timestamps", "--tail=1"
        )
        expect(r_pts.returncode == 0, r_pts.stderr)
        pts_lines = r_pts.stdout.splitlines()
        expect(len(pts_lines) == 1, f"expected 1 previous timestamped line, got: {pts_lines}")
        expect(
            RFC3339_NANO_LINE_RE.match(pts_lines[0]) is not None
            and pts_lines[0].endswith(" prev-exit-3"),
            f"unexpected --previous --timestamps --tail=1 line: {pts_lines[0]!r}",
        )
        return "pre-restart 400 + post-restart current (1.log) & --previous (0.log) + --timestamps OK"

    def test_04_follow_live_and_survives_log_rotation(self) -> str:
        p = self._create_pod("pod-rot", ["app"], node_name=self.server.node_name)
        log_path = self._cri_log_path(p, "app", 0)
        log_dir = log_path.parent
        base_dt = datetime.datetime.now(datetime.timezone.utc)

        def fmt_seq(start: int, end_inclusive: int) -> str:
            return "".join(
                _cri_line(_fmt_rfc3339_nano(base_dt, i * 1000), str(i))
                for i in range(start, end_inclusive + 1)
            )

        # Initial lines 1..50 before follow starts.
        f0 = open(log_path, "w", encoding="utf-8")
        try:
            f0.write(fmt_seq(1, 50))
            f0.flush()

            self.server.clear_requests()
            with self.start_bg_kubectl(
                f"follow-rot-{self.slug}", "logs", "-f", "pod-rot", "-n", self.ns
            ) as bg:
                # 1. Wait for initial lines 1..50.
                bg.wait_stdout(lambda t: "50\n" in t, timeout=15.0, desc="initial line 50")

                # 2. Live append 51..150 on original inode.
                f0.write(fmt_seq(51, 150))
                f0.flush()
                bg.wait_stdout(lambda t: "150\n" in t, timeout=15.0, desc="live line 150")

                # 3. Rotation 1: rename 0.log -> 0.log.0, flush trailing lines 151..180
                #    to the old fd (simulating runtime drain before close), then create
                #    fresh active 0.log (new inode) with lines 181..300.
                os.rename(log_path, log_dir / "0.log.0")
                f0.write(fmt_seq(151, 180))
                f0.flush()
                f0.close()
                f0 = None

                with open(log_path, "w", encoding="utf-8") as f1:
                    f1.write(fmt_seq(181, 300))
                    f1.flush()
                    bg.wait_stdout(
                        lambda t: "300\n" in t,
                        timeout=15.0,
                        desc="post-rotation-1 line 300",
                    )

                    # 4. Rotation 2: rename 0.log -> 0.log.1, flush 301..320 to old fd,
                    #    create fresh 0.log with 321..400 + END sentinel.
                    os.rename(log_path, log_dir / "0.log.1")
                    f1.write(fmt_seq(301, 320))
                    f1.flush()

                with open(log_path, "w", encoding="utf-8") as f2:
                    f2.write(fmt_seq(321, 400))
                    f2.write(_cri_line(_fmt_rfc3339_nano(base_dt, 999_000), "END"))
                    f2.flush()

                bg.wait_stdout(
                    lambda t: "END\n" in t,
                    timeout=15.0,
                    desc="post-rotation-2 END sentinel",
                )
                _, out, err = bg.stop()
        finally:
            if f0 is not None:
                f0.close()

        got_lines = out.splitlines()
        want_lines = [str(i) for i in range(1, 401)] + ["END"]
        expect(
            got_lines == want_lines,
            f"follow across 2 rotations mismatch: got {len(got_lines)} lines "
            f"(want {len(want_lines)}); head={got_lines[:5]!r} tail={got_lines[-5:]!r} stderr={err!r}",
        )
        self._expect_log_request(
            self.server.get_requests(),
            "pod-rot",
            statuses=(200,),
            query_has={"follow": "true"},
            context="follow-rotation",
        )

        # 5. Also verify `--follow --tail=3` emits only the last 3 lines + subsequent live appends.
        with self.start_bg_kubectl(
            f"follow-tail-{self.slug}",
            "logs",
            "-f",
            "--tail=3",
            "pod-rot",
            "-n",
            self.ns,
        ) as bg_tail:
            bg_tail.wait_stdout(lambda t: "END\n" in t, timeout=15.0, desc="tail=3 END")
            with open(log_path, "a", encoding="utf-8") as fa:
                fa.write(_cri_line(_fmt_rfc3339_nano(base_dt, 999_100), "live-after-tail-1"))
                fa.write(_cri_line(_fmt_rfc3339_nano(base_dt, 999_200), "live-after-tail-2"))
                fa.flush()
            bg_tail.wait_stdout(
                lambda t: "live-after-tail-2\n" in t,
                timeout=15.0,
                desc="live-after-tail-2",
            )
            _, tail_out, tail_err = bg_tail.stop()

        want_tail = ["399", "400", "END", "live-after-tail-1", "live-after-tail-2"]
        expect(
            tail_out.splitlines() == want_tail,
            f"follow --tail=3 mismatch: got {tail_out.splitlines()!r}, want {want_tail!r}, err={tail_err!r}",
        )
        return "live follow 1..400 + END across 2 rotations (0 gaps, 0 dups) + -f --tail=3 OK"

    def test_05_error_paths_and_rbac(self) -> str:
        # 1. Missing pod -> 404 NotFound
        self.server.clear_requests()
        r_404 = self.run_kubectl("logs", "pod-does-not-exist", "-n", self.ns)
        expect_fail(r_404, "missing pod logs")
        expect(
            'pods "pod-does-not-exist" not found' in r_404.stderr,
            f"expected not found stderr, got: {r_404.stderr!r}",
        )
        expect(
            any(q["method"] == "GET" and q["status"] == 404 for q in self.server.get_requests()),
            "expected HTTP 404 in /requests for missing pod",
        )

        # 2. Unscheduled Pending pod without spec.nodeName -> upstream kube-apiserver
        #    answers 204 No Content (empty stdout, rc 0).
        self._create_pod("pod-unsched", ["app"], node_name=None, phase=None)
        self.server.clear_requests()
        r_uns = self.run_kubectl(
            "logs", "pod-unsched", "-n", self.ns, "--pod-running-timeout=2s"
        )
        expect(
            r_uns.returncode == 0 and r_uns.stdout == "",
            f"expected empty 204 for unscheduled pod, got rc={r_uns.returncode} out={r_uns.stdout!r} err={r_uns.stderr!r}",
        )
        self._expect_log_request(
            self.server.get_requests(),
            "pod-unsched",
            statuses=(204,),
            context="unscheduled pod 204",
        )

        # 3. Scheduled pod whose container has not written a CRI log file yet -> 404 from kubelet.
        self._create_pod("pod-no-logs", ["app"], node_name=self.server.node_name)
        self.server.clear_requests()
        r_nolog = self.run_kubectl("logs", "pod-no-logs", "-n", self.ns)
        expect_fail(r_nolog, "scheduled pod with missing CRI log file")
        self._expect_log_request(
            self.server.get_requests(),
            "pod-no-logs",
            statuses=(404,),
            context="missing CRI log 404",
        )

        # 4. Pod scheduled to a nonexistent Node -> clean server error (404 node not found).
        self._create_pod("pod-ghost-node", ["app"], node_name="ghost-node")
        self.server.clear_requests()
        r_gn = self.run_kubectl("logs", "pod-ghost-node", "-n", self.ns)
        expect_fail(r_gn, "pod on nonexistent node")
        self._expect_log_request(
            self.server.get_requests(),
            "pod-ghost-node",
            statuses=(404,),
            context="missing node 404",
        )

        # 5. Malformed --since-time rejected cleanly.
        r_bad_ts = self.run_kubectl(
            "logs", "pod-single", "-n", self.ns, "--since-time=not-a-timestamp"
        )
        expect_fail(r_bad_ts, "malformed --since-time")

        # 6. RBAC `pods/log` `get` denial (403) when caller only has `get` on `pods`,
        #    then 200 OK once `pods/log` `get` is granted!
        ro_kc = self.server.readonly_kubeconfig
        pods_only_rbac = {
            "apiVersion": "v1",
            "kind": "List",
            "items": [
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "Role",
                    "metadata": {"name": "pods-only-reader", "namespace": self.ns},
                    "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}],
                },
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "RoleBinding",
                    "metadata": {"name": "pods-only-reader-rb", "namespace": self.ns},
                    "subjects": [
                        {
                            "kind": "User",
                            "apiGroup": "rbac.authorization.k8s.io",
                            "name": "rustkube-reader",
                        }
                    ],
                    "roleRef": {
                        "kind": "Role",
                        "apiGroup": "rbac.authorization.k8s.io",
                        "name": "pods-only-reader",
                    },
                },
            ],
        }
        r_cr_rbac = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=pods_only_rbac)
        expect(r_cr_rbac.returncode == 0, f"create pods-only RBAC: {r_cr_rbac.stderr}")
        self.server.sync_rbac()

        # rustkube-reader CAN get pod-single...
        r_ro_get = self.run_kubectl("get", "pod", "pod-single", "-n", self.ns, kubeconfig=ro_kc)
        expect(r_ro_get.returncode == 0, f"reader get pod failed: {r_ro_get.stderr}")

        # ...but CANNOT read pods/log -> 403 Forbidden!
        self.server.clear_requests()
        r_ro_deny = self.run_kubectl("logs", "pod-single", "-n", self.ns, kubeconfig=ro_kc)
        expect_fail(r_ro_deny, "RBAC pods/log 403 denial")
        expect(
            "forbidden" in r_ro_deny.stderr.lower(),
            f"expected 403 Forbidden stderr, got: {r_ro_deny.stderr!r}",
        )
        self._expect_log_request(
            self.server.get_requests(),
            "pod-single",
            statuses=(403,),
            context="RBAC pods/log 403",
        )

        # Grant `get` on `pods/log` -> rustkube-reader now gets 200 OK + log lines!
        pods_log_rbac = {
            "apiVersion": "v1",
            "kind": "List",
            "items": [
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "Role",
                    "metadata": {"name": "pods-log-reader", "namespace": self.ns},
                    "rules": [{"apiGroups": [""], "resources": ["pods/log"], "verbs": ["get"]}],
                },
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "RoleBinding",
                    "metadata": {"name": "pods-log-reader-rb", "namespace": self.ns},
                    "subjects": [
                        {
                            "kind": "User",
                            "apiGroup": "rbac.authorization.k8s.io",
                            "name": "rustkube-reader",
                        }
                    ],
                    "roleRef": {
                        "kind": "Role",
                        "apiGroup": "rbac.authorization.k8s.io",
                        "name": "pods-log-reader",
                    },
                },
            ],
        }
        r_cr_log_rbac = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=pods_log_rbac)
        expect(r_cr_log_rbac.returncode == 0, f"create pods/log RBAC: {r_cr_log_rbac.stderr}")
        self.server.sync_rbac()

        self.server.clear_requests()
        r_ro_ok = self.run_kubectl("logs", "pod-single", "-n", self.ns, kubeconfig=ro_kc)
        expect(r_ro_ok.returncode == 0, f"reader pods/log after grant failed: {r_ro_ok.stderr}")
        expect(
            r_ro_ok.stdout.splitlines() == ["single-1", "single-2", "part-a-part-b"],
            f"unexpected reader logs stdout: {r_ro_ok.stdout!r}",
        )
        self._expect_log_request(
            self.server.get_requests(),
            "pod-single",
            statuses=(200,),
            context="RBAC pods/log 200",
        )
        return "404 missing pod + 204 unscheduled + missing CRI log 404 + missing node 404 + bad --since-time + RBAC pods/log 403/200 OK"

    def run_all(self) -> bool:
        self._ensure_namespace()
        tests = [
            ("basic-and-multi-container", self.test_01_basic_and_multi_container),
            ("tail-limit-since-and-timestamps", self.test_02_tail_limit_since_and_timestamps),
            ("previous-before-and-after-restart", self.test_03_previous_before_and_after_restart),
            ("follow-live-and-survives-log-rotation", self.test_04_follow_live_and_survives_log_rotation),
            ("error-paths-and-rbac", self.test_05_error_paths_and_rbac),
        ]
        for name, fn in tests:
            self.check(name, fn)
        return self.failed == 0


def _expected_logs_baseline(
    slots: list[str],
) -> tuple[frozenset[str], frozenset[str], dict[str, int]]:
    """Validate the independently pinned 4 apiserver-profile + 26 node-profile
    `GROUPS['logs']` step IDs against `GROUPS['logs'].build()` and BOTH the
    pinned `control-plane` and `full-cluster` golden transcripts."""
    expect(
        len(EXPECTED_LOGS_APISERVER_STEP_IDS) == 4
        and len(EXPECTED_LOGS_NODES_STEP_IDS) == 26
        and EXPECTED_LOGS_APISERVER_STEP_IDS.isdisjoint(EXPECTED_LOGS_NODES_STEP_IDS),
        "frozen logs baseline sets must partition 4 apiserver + 26 nodes = 30 steps",
    )
    all_expected = EXPECTED_LOGS_APISERVER_STEP_IDS | EXPECTED_LOGS_NODES_STEP_IDS

    golden_rcs: dict[str, int] | None = None
    for slot in slots:
        cp_path = GOLDEN_CONTROL_PLANE_LOGS_DIR / f"kubectl-{slot}.json"
        expect(cp_path.is_file(), f"missing control-plane logs golden: {cp_path}")
        cp = json.loads(cp_path.read_text(encoding="utf-8"))
        cp_steps = cp.get("steps") or []
        cp_ids = [str(s.get("id", "")) for s in cp_steps]
        expect(
            len(cp_ids) == len(frozenset(cp_ids)) and frozenset(cp_ids) == all_expected,
            f"control-plane golden {cp_path.name} drifted from 30-step baseline",
        )
        slot_rcs: dict[str, int] = {}
        cp_passed: set[str] = set()
        cp_skipped: set[str] = set()
        for s in cp_steps:
            sid = str(s["id"])
            st = s.get("status")
            if st == "pass":
                cp_passed.add(sid)
                rc_val = s.get("rc")
                expect(
                    isinstance(rc_val, int),
                    f"control-plane golden {cp_path.name}/{sid} missing int rc: {rc_val!r}",
                )
                slot_rcs[sid] = rc_val
            elif st == "skip":
                cp_skipped.add(sid)
                expect(
                    s.get("reason") == "profile lacks: nodes",
                    f"control-plane golden {cp_path.name}/{sid} unexpected skip reason: {s.get('reason')!r}",
                )
            else:
                raise AssertionError(
                    f"control-plane golden {cp_path.name}/{sid} unexpected status: {st!r}"
                )
        expect(
            frozenset(cp_passed) == EXPECTED_LOGS_APISERVER_STEP_IDS,
            f"control-plane golden {cp_path.name} pass set mismatch: {sorted(cp_passed)}",
        )
        expect(
            frozenset(cp_skipped) == EXPECTED_LOGS_NODES_STEP_IDS,
            f"control-plane golden {cp_path.name} skip set mismatch: {sorted(cp_skipped)}",
        )
        if golden_rcs is None:
            golden_rcs = slot_rcs
        else:
            expect(
                slot_rcs == golden_rcs,
                f"control-plane golden {cp_path.name} rc map differs across slots: {slot_rcs} vs {golden_rcs}",
            )

        # Also cross-check full-cluster golden contains all 30 passing steps.
        fc_path = GOLDEN_FULL_CLUSTER_LOGS_DIR / f"kubectl-{slot}.json"
        expect(fc_path.is_file(), f"missing full-cluster logs golden: {fc_path}")
        fc = json.loads(fc_path.read_text(encoding="utf-8"))
        fc_steps = fc.get("steps") or []
        fc_passed = frozenset(str(s["id"]) for s in fc_steps if s.get("status") == "pass")
        expect(
            len(fc_steps) == 30 and fc_passed == all_expected,
            f"full-cluster golden {fc_path.name} drifted from 30 passing steps",
        )

    if golden_rcs is None:
        raise AssertionError("no kubectl slots selected for logs baseline")

    group = GROUPS["logs"]
    built = group.build()
    built_ids = [s.id for s in built]
    expect(
        len(built_ids) == len(frozenset(built_ids)) and frozenset(built_ids) == all_expected,
        f"GROUPS['logs'].build() drifted from 30-step baseline: "
        f"missing={sorted(all_expected - frozenset(built_ids))} "
        f"extra={sorted(frozenset(built_ids) - all_expected)}",
    )
    built_api = frozenset(s.id for s in built if s.requires == API)
    built_nodes = frozenset(s.id for s in built if s.requires == NODES)
    expect(
        built_api == EXPECTED_LOGS_APISERVER_STEP_IDS,
        f"GROUPS['logs'] API-profile steps drifted: {sorted(built_api)}",
    )
    expect(
        built_nodes == EXPECTED_LOGS_NODES_STEP_IDS,
        f"GROUPS['logs'] NODES-profile steps drifted: {sorted(built_nodes)}",
    )
    return EXPECTED_LOGS_APISERVER_STEP_IDS, EXPECTED_LOGS_NODES_STEP_IDS, golden_rcs


def run_registered_logs_group(
    server: HarnessServer,
    slots: list[str],
    bins: dict[str, tuple[str, Path]],
    versions: dict,
    workdir: Path,
    guard: SignalGuard,
    *,
    verbose: bool = False,
) -> tuple[int, int, list[str]]:
    """Execute the repository's registered `logs` capability group from
    `tools/kubectl-skew-harness` (`--profile apiserver`) verbatim against the
    live `HarnessServer` for every selected kubectl slot."""
    group = GROUPS["logs"]
    expected_pass_ids, expected_skip_ids, golden_rcs = _expected_logs_baseline(slots)
    skew_work = workdir / "skew-logs-work"
    skew_out = workdir / "skew-logs-out"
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
        profile="apiserver",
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
        f"==> [test-kubectl-logs] running registered skew-harness group '{group.name}' "
        f"(--profile apiserver; {len(expected_pass_ids)} apiserver steps/slot, "
        f"{len(expected_skip_ids)} full-cluster container-runtime steps gated by NODES)",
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
        "profile": "apiserver",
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
        failures.append(f"skew-logs: expected {len(slots)} slot results, got {len(results)}")

    seen_clients: set[str] = set()
    for row in results:
        client_id = row["client"]
        seen_clients.add(client_id)
        ver = row["version"]
        transcript_path = skew_out / group.name / f"{client_id}.json"
        step_failures = 0
        passed_ids: set[str] = set()
        failed_ids: set[str] = set()
        skipped_ids: set[str] = set()

        if not transcript_path.is_file():
            step_failures += 1
            failures.append(f"{client_id} ({ver}) skew-logs missing transcript: {transcript_path}")
        else:
            transcript = json.loads(transcript_path.read_text(encoding="utf-8"))
            if transcript.get("error"):
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-logs prepare: {transcript['error']}")
            for step in transcript.get("steps", []):
                step_id = str(step.get("id", ""))
                status = step.get("status")
                if status == "pass":
                    step_rc = step.get("rc")
                    expected_rc = golden_rcs.get(step_id)
                    if expected_rc is not None and step_rc != expected_rc:
                        failed_ids.add(step_id)
                        step_failures += 1
                        err_snip = str(step.get("stderr") or "").strip().replace("\n", " | ")[:240]
                        detail = f"expected rc={expected_rc}, got rc={step_rc!r}"
                        if err_snip:
                            detail = f"{detail} [stderr: {err_snip}]"
                        failures.append(f"{client_id} ({ver}) skew-logs/{step_id}: {detail}")
                    elif step_id in passed_ids:
                        step_failures += 1
                        failures.append(f"{client_id} ({ver}) skew-logs/{step_id}: duplicate pass")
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
                    failures.append(f"{client_id} ({ver}) skew-logs/{step_id}: {detail}")
                elif status == "skip":
                    skipped_ids.add(step_id)
                    reason = str(step.get("reason") or step.get("skip_reason") or "").strip()
                    if step_id not in expected_skip_ids or reason != "profile lacks: controllers, nodes":
                        step_failures += 1
                        failures.append(
                            f"{client_id} ({ver}) skew-logs/{step_id}: unexpected skip (reason={reason!r})"
                        )
                else:
                    step_failures += 1
                    failures.append(
                        f"{client_id} ({ver}) skew-logs/{step_id}: unexpected status {status!r}"
                    )

            missing_pass = sorted(expected_pass_ids - passed_ids - failed_ids)
            if missing_pass:
                step_failures += len(missing_pass)
                failures.append(
                    f"{client_id} ({ver}) skew-logs missing expected apiserver step(s): {missing_pass}"
                )
            unexpected_pass = sorted(passed_ids - expected_pass_ids)
            if unexpected_pass:
                step_failures += len(unexpected_pass)
                failures.append(
                    f"{client_id} ({ver}) skew-logs unexpected passing step(s): {unexpected_pass}"
                )
            missing_skip = sorted(expected_skip_ids - skipped_ids)
            if missing_skip:
                step_failures += len(missing_skip)
                failures.append(
                    f"{client_id} ({ver}) skew-logs missing expected NODES-gated step(s): {missing_skip}"
                )

        passed += len(passed_ids & expected_pass_ids)
        if row.get("cleanup_errors"):
            for ce in row["cleanup_errors"]:
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-logs cleanup: {ce}")
        if (
            row["status"] != "PASS"
            or int(row["pass"]) != len(expected_pass_ids)
            or int(row["skip"]) != len(expected_skip_ids)
            or passed_ids != expected_pass_ids
            or skipped_ids != expected_skip_ids
        ):
            if step_failures == 0:
                step_failures = max(1, int(row["fail"]))
                failures.append(
                    f"{client_id} ({ver}) skew-logs status={row['status']} "
                    f"(pass={row['pass']}/{len(expected_pass_ids)}, "
                    f"skip={row['skip']}/{len(expected_skip_ids)}, fail={row['fail']})"
                )
        failed += step_failures

    expected_clients = {f"kubectl-{s}" for s in slots}
    if seen_clients != expected_clients:
        failed += 1
        failures.append(
            f"skew-logs client set mismatch: expected={sorted(expected_clients)} got={sorted(seen_clients)}"
        )

    if summary["overall"] != "PASS" and failed == 0:
        failed += 1
        failures.append(f"skew-logs overall status={summary['overall']}")

    return passed, failed, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RustKube Phase-1 test-kubectl-logs gate")
    ap.add_argument(
        "--harness-bin",
        required=True,
        help="Path to built rk-apiserver client_go_harness binary",
    )
    ap.add_argument(
        "--kubectl",
        help="Comma-separated kubectl minor slots (default: all pinned in versions.json)",
    )
    ap.add_argument(
        "--cache-dir",
        default=str(skew_install.default_cache_dir()),
        help="Pinned binary cache directory",
    )
    ap.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Verbose output for registered skew-harness steps",
    )
    args = ap.parse_args(argv)

    versions = skew_install.load_versions()
    slots = args.kubectl.split(",") if args.kubectl else list(versions["kubectl"])
    bad = [s for s in slots if s not in versions["kubectl"]]
    if bad:
        raise SystemExit(
            f"unknown kubectl slot(s) {bad}; pinned: {', '.join(versions['kubectl'])}"
        )

    cache = Path(args.cache_dir)
    bins = {
        s: (versions["kubectl"][s]["version"], skew_install.resolve(cache, "kubectl", s))
        for s in slots
    }

    total_pass = 0
    total_fail = 0
    all_failures: list[str] = []
    t0 = time.monotonic()

    with SignalGuard() as guard:
        try:
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-logs-") as td:
                workdir = Path(td)
                with HarnessServer(Path(args.harness_bin), workdir, guard=guard) as server:
                    print(
                        f"==> [test-kubectl-logs] live rk-apiserver (RBAC + admission + mTLS node_proxy) "
                        f"ready at {server.url} -> kubelet {server.kubelet_url} (node={server.node_name})",
                        flush=True,
                    )
                    for slot in slots:
                        ver, kbin = bins[slot]
                        print(
                            f"==> [test-kubectl-logs] testing kubectl {slot} ({ver})",
                            flush=True,
                        )
                        runner = Runner(server, slot, ver, kbin, workdir)
                        runner.run_all()
                        total_pass += runner.passed
                        total_fail += runner.failed
                        all_failures.extend(runner.failures)

                    skew_pass, skew_fail, skew_failures = run_registered_logs_group(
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
        except Interrupted as exc:
            with guard.deferred():
                kill_children()
            print(
                f"test-kubectl-logs: interrupted by {signal.Signals(exc.signum).name}; "
                "harness process group cleaned up",
                file=sys.stderr,
                flush=True,
            )
            return exc.exit_code

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}" for s in slots)
    print(
        f"==> [test-kubectl-logs] summary: {total_pass} passed, {total_fail} failed ({elapsed}s) "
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
