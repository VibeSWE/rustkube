#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-exec-attach-cp`: live unmodified `kubectl`
(v1.36 / v1.37 / v1.38 skew matrix) exec / attach / cp verification against
live HTTPS `rk-apiserver` proxying over verified mTLS to a live
`rk-kubelet-streaming` server (`--enable-exec-attach` / `node_proxy`).

Executes BOTH:
  1. Targeted exit-criteria E2E tests across every selected pinned `kubectl`
     slot (`1.36`, `1.37`, `1.38`):
     - `kubectl exec`: exact non-zero exit code (`exit 3`), stdout/stderr
       separation when `-t` is false, missing binary error over an upgraded
       exec channel, multi-container `-c side` and default-container selection,
       over BOTH WebSocket v5 (`v5.channel.k8s.io`), forced SPDY/3.1
       (`KUBECTL_REMOTE_COMMAND_WEBSOCKETS=false`, `v4.channel.k8s.io` for
       `kubectl <= 1.37`), AND server-side WebSocket->SPDY translation against
       a Node without `ExtendWebSocketsToKubelet` (all 3 slots!).
     - `kubectl exec -i`: true stdin half-close (`sh -c 'cat; echo EOF-SEEN'`)
       plus stderr separation over WebSocket v5, forced SPDY/3.1, and WS->SPDY
       translation.
     - `kubectl exec -it`: real PTY (`pty.openpty()`), initial size `(40, 120)`
       with exact non-zero exit code (`3` and `7`), and live mid-session
       terminal resize (`TIOCSWINSZ` -> `SIGWINCH` -> `(50, 100)`) verifying
       both `stty size` and remote `SIGWINCH` trap delivery over WebSocket v5,
       forced SPDY/3.1, and WS->SPDY translation.
     - `kubectl cp`: 100 MiB (`104_857_600` bytes) high-entropy pseudo-random
       file upload -> remote `wc -c` + `sha256sum` -> download -> exact
       byte-length and SHA-256 identity check over WebSocket v5 AND forced
       SPDY/3.1 (or WS->SPDY translation on `1.38`).
     - `kubectl attach`: live `-i` non-TTY attach (stdout/stderr separation,
       multi-attach persistence across detach, multi-container `-c side`, clean
       exit on container quit) AND live `-it` TTY attach (real PTY resize +
       exit) over WebSocket v5, forced SPDY/3.1, and WS->SPDY translation.
     - Error paths & RBAC: missing pod (`404`), unknown container (`400`),
       unscheduled/pending pod (`400`), and RBAC `pods/exec` + `pods/attach`
       (`AuthorizePodWebsocketUpgradeCreatePermission`: `403` without `create`
       or without `get`, `101` once both are granted; SPDY `POST` works with
       `create` alone).
     - Transport observability: every streaming check verifies BOTH client-side
       `-v=8` `transport_evidence` (zero silent fallback) AND server-side
       `/requests` (`status=101`, `response_upgrade`, `upgrade_protocol`).
  2. The repository's registered `GROUPS["exec-attach-cp"]` capability group
     (`--profile apiserver`) verbatim across every selected slot, verifying
     transcript presence, 0 unexpected skips, and an independent pinned
     29-step baseline (6 `API` + 23 `NODES`) cross-checked against BOTH the
     `control-plane` and `full-cluster` golden transcripts.
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import hashlib
import http.client
import json
import os
import pty
import random
import re
import secrets
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
GOLDEN_CONTROL_PLANE_DIR = (
    SKEW_DIR / "golden" / "kube-apiserver-v1.37.3" / "control-plane" / "exec-attach-cp"
)
GOLDEN_FULL_CLUSTER_DIR = (
    SKEW_DIR / "golden" / "k3s-v1.37.3" / "full-cluster" / "exec-attach-cp"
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
from skewharness import util as skew_util  # noqa: E402
from skewharness.util import (  # noqa: E402
    defer_signals,
    register_child,
    run_in_group,
    strip_klog,
    transport_evidence,
    unregister_child,
)

DEFAULT_STARTUP_TIMEOUT_S = 30.0
HUNDRED_MIB = 100 * 1024 * 1024
SPDY_ENV = {"KUBECTL_REMOTE_COMMAND_WEBSOCKETS": "false"}
SPDY_MAX_MINOR = 37

# Independently pinned step IDs from `GROUPS["exec-attach-cp"]` (29 total:
# 6 API-profile + 23 NODES-profile), cross-checked against BOTH
# `GROUPS["exec-attach-cp"].build()` and the pinned control-plane / full-cluster
# golden transcripts so drift or unexpected skips always fail loudly.
EXPECTED_APISERVER_STEP_IDS = frozenset(
    {
        "mk-pending",
        "exec-pending",
        "attach-pending",
        "cp-pending-source",
        "cp-pending",
        "exec-not-found",
    }
)
EXPECTED_NODES_STEP_IDS = frozenset(
    {
        "mk-pod",
        "mk-attach-pod",
        "ep1-ready",
        "ep-attach-ready",
        "exec-rc-ws",
        "exec-stdin-half-close-ws",
        "exec-container-ws",
        "exec-not-found-binary-ws",
        "exec-tty-ws",
        "exec-tty-resize-ws",
        "exec-rc-spdy",
        "exec-stdin-half-close-spdy",
        "exec-container-spdy",
        "exec-not-found-binary-spdy",
        "exec-tty-spdy",
        "exec-tty-resize-spdy",
        "attach-ws",
        "attach-spdy",
        "cp-make-file",
        "cp-upload",
        "cp-remote-sha",
        "cp-download",
        "cp-download-sha",
    }
)
EXPECTED_SPDY_ONLY_STEP_IDS = frozenset(
    {
        "exec-rc-spdy",
        "exec-stdin-half-close-spdy",
        "exec-container-spdy",
        "exec-not-found-binary-spdy",
        "exec-tty-spdy",
        "exec-tty-resize-spdy",
        "attach-spdy",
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


def _set_winsize(fd: int, rows: int, cols: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def _sha256_file(path: Path) -> tuple[int, str]:
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            total += len(chunk)
            h.update(chunk)
    return total, h.hexdigest()


def _drain_pipes_bounded(pipes: list[tuple[object, bytearray]], timeout: float = 0.5) -> None:
    """Drain any remaining buffered bytes from open pipes within `timeout` seconds
    using `select` + raw `os.read`, never blocking indefinitely on an open write end."""
    deadline = time.monotonic() + timeout
    while True:
        open_pipes = [(fh, buf) for fh, buf in pipes if not fh.closed]
        if not open_pipes:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        r, _, _ = select.select([fh for fh, _ in open_pipes], [], [], remaining)
        if not r:
            break
        for fh in r:
            buf = next(b for f, b in open_pipes if f is fh)
            try:
                chunk = os.read(fh.fileno(), 65536)
            except OSError:
                chunk = b""
            if chunk:
                buf.extend(chunk)
            else:
                try:
                    fh.close()
                except OSError:
                    pass


def _leader_exited_unreaped(proc: subprocess.Popen) -> bool:
    """Observe whether `proc` has exited WITHOUT reaping it (`WNOWAIT`), keeping
    its PID/PGID pinned in the kernel until `_terminate_and_reap_group` reaps it."""
    if proc.returncode is not None:
        return True
    try:
        res = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
    except ChildProcessError:
        return True
    return res is not None


def _wait_leader_unreaped(proc: subprocess.Popen, timeout: float) -> bool:
    """Wait up to `timeout` seconds for `proc` to exit WITHOUT reaping it."""
    deadline = time.monotonic() + max(0.0, timeout)
    sleep_s = 0.002
    while True:
        if _leader_exited_unreaped(proc):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(sleep_s, remaining))
        sleep_s = min(sleep_s * 2.0, 0.02)


def _other_group_members_exist(pgid: int, leader_pid: int) -> bool:
    """Return True if any live (non-zombie) process other than `leader_pid`
    still belongs to process group `pgid`."""
    try:
        entries = os.listdir("/proc")
    except OSError:
        return False
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == leader_pid:
            continue
        try:
            with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="ignore") as fh:
                stat = fh.read()
        except OSError:
            continue
        idx = stat.rfind(")")
        if idx < 0:
            continue
        fields = stat[idx + 2 :].split()
        if len(fields) >= 3 and fields[0] != "Z":
            try:
                if int(fields[2]) == pgid:
                    return True
            except ValueError:
                continue
    return False


def _terminate_and_reap_group(
    proc: subprocess.Popen,
    *,
    pgid: int | None = None,
    sigterm_grace: float = 0.0,
    already_exited: bool = False,
) -> int | None:
    """Pin leader identity while terminating and draining its process group, then
    reap the leader ONCE at the very end.

    If `proc` was already reaped (`proc.returncode is not None`), skips `killpg`
    completely so a recycled PGID can never be signaled.
    """
    if proc.returncode is not None:
        return proc.returncode

    target_pgid = pgid if pgid is not None else proc.pid
    if target_pgid <= 1 or target_pgid == os.getpgrp():
        target_pgid = None

    leader_done = already_exited or _leader_exited_unreaped(proc)

    if not leader_done and sigterm_grace > 0.0:
        if target_pgid is not None:
            try:
                os.killpg(target_pgid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        else:
            try:
                os.kill(proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        leader_done = _wait_leader_unreaped(proc, sigterm_grace)

    # Leader is STILL unreaped here, so `target_pgid` is pinned by the kernel.
    if not leader_done or (target_pgid is not None and _other_group_members_exist(target_pgid, proc.pid)):
        if target_pgid is not None:
            try:
                os.killpg(target_pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        if not leader_done:
            try:
                os.kill(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        if target_pgid is not None:
            drain_deadline = time.monotonic() + 0.5
            while (
                _other_group_members_exist(target_pgid, proc.pid)
                and time.monotonic() < drain_deadline
            ):
                try:
                    os.killpg(target_pgid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    break
                time.sleep(0.01)

    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    return proc.returncode


def kill_children(grace: float = 2.0) -> int:
    """Terminate and reap every registered child process group via
    `_terminate_and_reap_group` so a reaped leader's saved PGID is NEVER
    signaled after PID/PGID reuse becomes possible."""
    with skew_util._LOCK:  # noqa: SLF001 - shared child registry from skewharness.util
        procs = list(skew_util._CHILDREN)  # noqa: SLF001
        skew_util._CHILDREN.clear()  # noqa: SLF001
    alive = 0
    for proc in procs:
        if not _leader_exited_unreaped(proc):
            alive += 1
        _terminate_and_reap_group(
            proc,
            pgid=skew_util.child_pgid(proc),
            sigterm_grace=grace,
        )
    return alive


def _write_random_file(path: Path, size: int, seed: int) -> str:
    rnd = random.Random(seed)
    h = hashlib.sha256()
    with open(path, "wb") as out:
        left = size
        while left > 0:
            n = min(left, 1 << 20)
            block = rnd.randbytes(n)
            h.update(block)
            out.write(block)
            left -= n
    return h.hexdigest()


class HarnessServer:
    """Manages a live `rk-apiserver` (`client_go_harness`) subprocess with
    real mTLS authn, RBAC authz, built-in admission, and a live mTLS
    `rk-kubelet-streaming` server with real confined exec/attach wired
    through `node_proxy`."""

    def __init__(
        self,
        binary: Path,
        workdir: Path,
        guard: SignalGuard,
        *,
        node_name: str = "worker-1",
        spdy_node_name: str = "worker-spdy",
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT_S,
    ) -> None:
        self.binary = binary
        self.workdir = workdir
        self.guard = guard
        self.node_name = node_name
        self.spdy_node_name = spdy_node_name
        self.startup_timeout = startup_timeout
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.readonly_kubeconfig = workdir / "reader.kubeconfig"
        self.kubelet_exec_root = workdir / "kubelet-exec-root"
        self.kubelet_exec_root.mkdir(parents=True, exist_ok=True)
        self.proc: subprocess.Popen[bytes] | None = None
        self.pgid: int | None = None
        self.url = ""
        self.admin_url = ""
        self.kubelet_url = ""
        self.kubelet_port = 0
        self.spdy_kubelet_url = ""
        self.spdy_kubelet_port = 0
        self.exec_mount_namespace = False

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
                    if _leader_exited_unreaped(proc):
                        rc = _terminate_and_reap_group(proc, pgid=pgid, already_exited=True)
                        shutdown_error = (
                            f"harness exited prematurely before /shutdown "
                            f"(returncode={rc})"
                        )
                    elif not self.admin_url:
                        shutdown_error = "harness admin_url missing during graceful shutdown"
                    else:
                        try:
                            resp = self.admin_request("POST", "/shutdown", timeout=15.0)
                            if not isinstance(resp, dict) or resp.get("ok") is not True:
                                shutdown_error = f"unexpected /shutdown response: {resp!r}"
                            if _wait_leader_unreaped(proc, timeout=10.0):
                                rc = _terminate_and_reap_group(
                                    proc, pgid=pgid, already_exited=True
                                )
                                if rc != 0:
                                    shutdown_error = (
                                        f"harness exited non-zero after /shutdown (returncode={rc})"
                                    )
                            else:
                                shutdown_error = (
                                    "harness did not exit within 10s after /shutdown"
                                )
                        except Exception as exc:  # noqa: BLE001 - still hard-kill below
                            shutdown_error = f"graceful harness /shutdown failed: {exc}"
                elif not _leader_exited_unreaped(proc) and self.admin_url:
                    # On SIGINT/SIGTERM or escaping exception, still attempt a short
                    # bounded POST /shutdown so `client_go_harness` tears down every
                    # setsid exec/attach child process group cleanly before escalation.
                    try:
                        self.admin_request("POST", "/shutdown", timeout=2.0)
                        _wait_leader_unreaped(proc, timeout=3.0)
                    except Exception:  # noqa: BLE001 - escalate to SIGTERM/SIGKILL below
                        pass

                # Idempotent: if graceful shutdown already reaped `proc`, skips `killpg`.
                _terminate_and_reap_group(proc, pgid=pgid, sigterm_grace=2.0)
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
                        "--enable-exec-attach",
                        "--kubelet-exec-root",
                        str(self.kubelet_exec_root),
                        "--kubelet-node-name",
                        self.node_name,
                        "--kubelet-spdy-node-name",
                        self.spdy_node_name,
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
                or not info.get("kubelet_port")
                or not info.get("spdy_kubelet_url")
                or not info.get("spdy_kubelet_port")
            ):
                raise RuntimeError(f"malformed READY payload: {info!r}")
            self.url = str(info["url"])
            self.admin_url = str(info["admin_url"])
            self.kubelet_url = str(info["kubelet_url"])
            self.kubelet_port = int(info["kubelet_port"])
            self.spdy_kubelet_url = str(info["spdy_kubelet_url"])
            self.spdy_kubelet_port = int(info["spdy_kubelet_port"])
            self.exec_mount_namespace = bool(info.get("exec_mount_namespace", False))
            return self
        except BaseException:
            self._cleanup(graceful=False)
            raise

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._cleanup(graceful=exc_type is None and self.guard.received is None)

    def admin_request(self, method: str, path: str, *, timeout: float = 15.0) -> dict | list:
        u = urlsplit(self.admin_url)
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)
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
        self.admin_request("DELETE", "/kubelet-requests")

    def get_requests(self) -> list[dict]:
        data = self.admin_request("GET", "/requests")
        expect(isinstance(data, list), f"expected request log list, got {type(data).__name__}")
        return data

    def get_kubelet_requests(self) -> list[dict]:
        data = self.admin_request("GET", "/kubelet-requests")
        expect(
            isinstance(data, list), f"expected kubelet request log list, got {type(data).__name__}"
        )
        return data

    def sync_rbac(self) -> dict:
        data = self.admin_request("POST", "/rbac/sync")
        expect(isinstance(data, dict), f"expected rbac sync dict, got {type(data).__name__}")
        return data


def _pod_manifest(
    name: str,
    containers: list[dict],
    *,
    node_name: str | None = None,
    labels: dict[str, str] | None = None,
    restart_policy: str = "Always",
) -> dict:
    spec: dict = {
        "restartPolicy": restart_policy,
        "containers": containers,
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
    """Executes targeted `kubectl exec` / `attach` / `cp` E2E tests against live
    HTTPS `rk-apiserver` -> mTLS `rk-kubelet-streaming` for one pinned kubectl slot."""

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
        self.minor = int(slot.split(".")[1])
        self.version = version
        self.kubectl = kubectl
        self.slug = slot.replace(".", "-")
        self.ns = f"exec-{self.slug}"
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

    def _kubectl_cmd(
        self,
        *args: str,
        kubeconfig: Path | None = None,
        verbose: bool = False,
    ) -> list[str]:
        kc = kubeconfig or self.server.kubeconfig
        cmd = [
            str(self.kubectl),
            f"--kubeconfig={kc}",
            f"--cache-dir={self.shared_cache}",
        ]
        if verbose:
            cmd.append("-v=8")
        cmd.extend(args)
        return cmd

    def run_kubectl(
        self,
        *args: str,
        stdin: str | dict | None = None,
        kubeconfig: Path | None = None,
        extra_env: dict[str, str] | None = None,
        verbose: bool = False,
        timeout: float = 30,
    ) -> subprocess.CompletedProcess[str]:
        cmd = self._kubectl_cmd(*args, kubeconfig=kubeconfig, verbose=verbose)
        if stdin is None:
            input_text = None
        elif isinstance(stdin, str):
            input_text = stdin
        else:
            input_text = json.dumps(stdin)
        rc, out, err = run_in_group(
            cmd,
            input_text,
            timeout,
            self._env(kubeconfig=kubeconfig, extra_env=extra_env),
            self.workdir,
        )
        if rc is None:
            return subprocess.CompletedProcess(
                cmd, 124, out, err + f"\n<timed out after {timeout}s>"
            )
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def run_pty_kubectl(
        self,
        *args: str,
        size: tuple[int, int] = (40, 120),
        resize_to: tuple[int, int] | None = None,
        resize_after: float = 1.0,
        stdin_steps: list[tuple[float, bytes]] | None = None,
        extra_env: dict[str, str] | None = None,
        verbose: bool = True,
        timeout: float = 30.0,
    ) -> subprocess.CompletedProcess[str]:
        """Run `kubectl` attached to a real Linux PTY (`pty.openpty()`), optionally
        delivering `TIOCSWINSZ` + `SIGWINCH` and timed PTY input, while keeping
        kubectl's stderr (`-v=8` logs) on a separate pipe."""
        cmd = self._kubectl_cmd(*args, verbose=verbose)
        master, slave = pty.openpty()
        _set_winsize(slave, size[0], size[1])
        slave_open = True
        proc: subprocess.Popen | None = None
        out = bytearray()
        err = bytearray()
        t0 = time.monotonic()
        resized = resize_to is None
        pending_inputs = list(stdin_steps or [])
        master_open = True
        timed_out = False
        try:
            with defer_signals():
                proc = subprocess.Popen(
                    cmd,
                    stdin=slave,
                    stdout=slave,
                    stderr=subprocess.PIPE,
                    env=self._env(extra_env=extra_env),
                    cwd=self.workdir,
                    start_new_session=True,
                    preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
                )
                register_child(proc, pgid=proc.pid)
            os.close(slave)
            slave_open = False
            expect(proc.stderr is not None, "pty kubectl stderr pipe missing")
            stderr_pipe = proc.stderr
            while True:
                elapsed = time.monotonic() - t0
                if not resized and resize_to is not None and elapsed >= resize_after:
                    _set_winsize(master, resize_to[0], resize_to[1])
                    if not _leader_exited_unreaped(proc):
                        try:
                            os.killpg(proc.pid, signal.SIGWINCH)
                        except ProcessLookupError:
                            pass
                    resized = True
                while pending_inputs and elapsed >= pending_inputs[0][0]:
                    _, payload = pending_inputs.pop(0)
                    try:
                        os.write(master, payload)
                    except OSError:
                        pass
                fds: list[object] = []
                if master_open:
                    fds.append(master)
                if not stderr_pipe.closed:
                    fds.append(stderr_pipe)
                r, _, _ = select.select(fds, [], [], 0.05) if fds else ([], [], [])
                for fh in r:
                    if fh is master:
                        try:
                            chunk = os.read(master, 65536)
                        except OSError:
                            chunk = b""
                        if chunk:
                            out.extend(chunk)
                        elif _leader_exited_unreaped(proc):
                            master_open = False
                    else:
                        chunk = os.read(stderr_pipe.fileno(), 65536)
                        if chunk:
                            err.extend(chunk)
                        else:
                            stderr_pipe.close()
                if not r and _leader_exited_unreaped(proc):
                    break
                if not fds and _leader_exited_unreaped(proc):
                    break
                if elapsed > timeout:
                    timed_out = True
                    break
            if not timed_out:
                _wait_leader_unreaped(proc, timeout=5.0)
            with defer_signals():
                _terminate_and_reap_group(
                    proc, pgid=proc.pid, already_exited=_leader_exited_unreaped(proc)
                )
                unregister_child(proc)
            _drain_pipes_bounded([(stderr_pipe, err)], timeout=0.5)
        finally:
            with defer_signals():
                if proc is not None:
                    _terminate_and_reap_group(proc, pgid=proc.pid)
                    if proc.stderr is not None and not proc.stderr.closed:
                        try:
                            proc.stderr.close()
                        except OSError:
                            pass
                    unregister_child(proc)
                if slave_open:
                    try:
                        os.close(slave)
                    except OSError:
                        pass
                try:
                    os.close(master)
                except OSError:
                    pass
        rc = 124 if timed_out else (proc.returncode if proc is not None and proc.returncode is not None else 1)
        return subprocess.CompletedProcess(
            cmd,
            rc,
            out.decode("utf-8", "replace").replace("\r\n", "\n"),
            err.decode("utf-8", "replace"),
        )

    def run_attach_pipe(
        self,
        *args: str,
        send_chunks: list[bytes],
        wait_stdout: bytes,
        wait_stderr: bytes | None = None,
        expect_exit: bool = False,
        extra_env: dict[str, str] | None = None,
        verbose: bool = True,
        timeout: float = 25.0,
    ) -> subprocess.CompletedProcess[str]:
        """Run `kubectl attach -i` with live piped stdin/stdout/stderr:
        writes `send_chunks` once attached, waits for `wait_stdout` (and
        optional `wait_stderr`), then either waits for natural container exit
        (`expect_exit=True`) or detaches cleanly with `SIGINT`."""
        cmd = self._kubectl_cmd(*args, verbose=verbose)
        proc: subprocess.Popen | None = None
        out = bytearray()
        err = bytearray()
        sent = False
        timed_out = False
        t0 = time.monotonic()
        deadline = t0 + timeout
        try:
            with defer_signals():
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=self._env(extra_env=extra_env),
                    cwd=self.workdir,
                    start_new_session=True,
                )
                register_child(proc, pgid=proc.pid)
            expect(
                proc.stdin is not None and proc.stdout is not None and proc.stderr is not None,
                "attach pipes missing",
            )
            stdin_pipe = proc.stdin
            stdout_pipe = proc.stdout
            stderr_pipe = proc.stderr
            while time.monotonic() < deadline:
                stdout_ok = wait_stdout in out
                stderr_ok = wait_stderr is None or wait_stderr in err
                if sent and stdout_ok and stderr_ok:
                    if expect_exit:
                        if _leader_exited_unreaped(proc):
                            break
                    else:
                        break
                fds = [fh for fh in (stdout_pipe, stderr_pipe) if not fh.closed]
                r, _, _ = select.select(fds, [], [], 0.05) if fds else ([], [], [])
                for fh in r:
                    chunk = os.read(fh.fileno(), 65536)
                    if not chunk:
                        fh.close()
                        continue
                    if fh is stdout_pipe:
                        out.extend(chunk)
                    else:
                        err.extend(chunk)
                if not sent and (b"press enter" in err or (time.monotonic() - t0) >= 1.5):
                    for payload in send_chunks:
                        try:
                            stdin_pipe.write(payload)
                            stdin_pipe.flush()
                        except BrokenPipeError:
                            break
                    sent = True
                if _leader_exited_unreaped(proc):
                    break
            else:
                timed_out = True

            if expect_exit and not timed_out:
                rem = max(0.05, deadline - time.monotonic())
                if not _wait_leader_unreaped(proc, timeout=rem):
                    timed_out = True
            elif not expect_exit and not timed_out and not _leader_exited_unreaped(proc):
                try:
                    os.killpg(proc.pid, signal.SIGINT)
                except ProcessLookupError:
                    pass
                _wait_leader_unreaped(proc, timeout=5.0)

            # Leader is STILL unreaped here (PGID pinned): kill & drain any surviving
            # group members and reap the leader once BEFORE draining pipes.
            with defer_signals():
                _terminate_and_reap_group(
                    proc, pgid=proc.pid, already_exited=_leader_exited_unreaped(proc)
                )
                unregister_child(proc)
            _drain_pipes_bounded([(stdout_pipe, out), (stderr_pipe, err)], timeout=0.5)
        finally:
            with defer_signals():
                if proc is not None:
                    _terminate_and_reap_group(proc, pgid=proc.pid)
                    for fh in (proc.stdin, proc.stdout, proc.stderr):
                        if fh is not None and not fh.closed:
                            try:
                                fh.close()
                            except OSError:
                                pass
                    unregister_child(proc)
        rc = 124 if timed_out else (proc.returncode if proc is not None and proc.returncode is not None else 1)
        return subprocess.CompletedProcess(
            cmd,
            rc,
            out.decode("utf-8", "replace"),
            err.decode("utf-8", "replace"),
        )

    def _assert_transport(
        self,
        *,
        stderr: str,
        reqs: list[dict],
        pod_name: str,
        subresource: str,
        want_transport: str,
        context: str,
        kubelet_node: str | None = None,
        want_kubelet_transport: str | None = None,
        kubelet_reqs: list[dict] | None = None,
    ) -> None:
        """Verify BOTH client-side `-v=8` transport evidence (zero silent fallback),
        server-side `/requests` upgrade record (`status=101`, `response_upgrade`,
        `upgrade_protocol`), AND kubelet-side `/kubelet-requests` protocol record
        (proving genuine WS->SPDY translation on the kubelet leg for `worker-spdy`)."""
        ev = transport_evidence(stderr)
        expect(
            ev["negotiated"] == want_transport and not ev["fallback"],
            f"{context}: expected client transport={want_transport!r} (no fallback), got {ev!r}",
        )
        want_proto = "v5.channel.k8s.io" if want_transport == "websocket" else "v4.channel.k8s.io"
        expect(
            ev["protocol"] == want_proto,
            f"{context}: expected client protocol={want_proto!r}, got {ev!r}",
        )

        want_path = f"/api/v1/namespaces/{self.ns}/pods/{pod_name}/{subresource}"
        matches = [
            q
            for q in reqs
            if urlsplit(str(q.get("target") or "")).path == want_path
            and q.get("status") == 101
        ]
        expect(
            bool(matches),
            f"{context}: expected 101 upgrade in /requests for {want_path}, got: {reqs}",
        )
        rec = matches[-1]
        if want_transport == "websocket":
            expect(
                str(rec.get("request_upgrade", "")).lower() == "websocket"
                and str(rec.get("response_upgrade", "")).lower() == "websocket"
                and rec.get("upgrade_protocol") == "v5.channel.k8s.io",
                f"{context}: server /requests mismatch for websocket: {rec!r}",
            )
        else:
            expect(
                str(rec.get("request_upgrade", "")).upper() == "SPDY/3.1"
                and str(rec.get("response_upgrade", "")).upper() == "SPDY/3.1"
                and rec.get("upgrade_protocol") == "v4.channel.k8s.io",
                f"{context}: server /requests mismatch for SPDY: {rec!r}",
            )

        # Kubelet-side protocol assertion via `/kubelet-requests`.
        kreqs = self.server.get_kubelet_requests() if kubelet_reqs is None else kubelet_reqs
        expected_k_node = kubelet_node or self.server.node_name
        expected_k_transport = want_kubelet_transport or (
            "spdy"
            if expected_k_node == self.server.spdy_node_name or want_transport == "spdy"
            else "websocket"
        )
        k_prefix = f"/{subresource}/{self.ns}/{pod_name}/"
        k_matches = [
            q
            for q in kreqs
            if q.get("node") == expected_k_node
            and str(q.get("path") or "").startswith(k_prefix)
            and q.get("status") == 101
        ]
        expect(
            bool(k_matches),
            f"{context}: expected 101 in /kubelet-requests on node={expected_k_node!r} "
            f"prefix={k_prefix!r}, got: {kreqs!r}",
        )
        krec = k_matches[-1]
        if expected_k_transport == "websocket":
            expect(
                krec.get("method") == "GET"
                and str(krec.get("request_upgrade", "")).lower() == "websocket"
                and str(krec.get("response_upgrade", "")).lower() == "websocket"
                and krec.get("upgrade_protocol") == "v5.channel.k8s.io",
                f"{context}: kubelet /kubelet-requests mismatch for websocket: {krec!r}",
            )
        else:
            expect(
                krec.get("method") == "POST"
                and str(krec.get("request_upgrade", "")).upper() == "SPDY/3.1"
                and str(krec.get("response_upgrade", "")).upper() == "SPDY/3.1"
                and krec.get("upgrade_protocol") == "v4.channel.k8s.io",
                f"{context}: kubelet /kubelet-requests mismatch for SPDY: {krec!r}",
            )
        if expected_k_node == self.server.spdy_node_name:
            bad_ws = [
                q
                for q in kreqs
                if q.get("node") == self.server.spdy_node_name
                and str(q.get("response_upgrade", "")).lower() == "websocket"
            ]
            expect(
                not bad_ws,
                f"{context}: SPDY-only kubelet {self.server.spdy_node_name!r} must never serve WebSocket: {bad_ws!r}",
            )

    def _transport_matrix(
        self, ws_pod: str, spdy_node_pod: str
    ) -> list[tuple[str, str, str, str, dict[str, str]]]:
        """Return list of `(label, pod_name, client_transport, kubelet_node, extra_env)` covering:
        1. Direct WebSocket v5 (`ws` -> WS-capable `worker-1`)
        2. Forced SPDY/3.1 (`spdy` -> `worker-1`, for `kubectl <= 1.37`)
        3. Server-side WS->SPDY translation (`ws-to-spdy` -> SPDY-only `worker-spdy`, all slots!)
        """
        modes: list[tuple[str, str, str, str, dict[str, str]]] = [
            ("ws", ws_pod, "websocket", self.server.node_name, {}),
        ]
        if self.minor <= SPDY_MAX_MINOR:
            modes.append(("spdy", ws_pod, "spdy", self.server.node_name, SPDY_ENV))
        modes.append(("ws-to-spdy", spdy_node_pod, "websocket", self.server.spdy_node_name, {}))
        return modes

    def _ensure_namespace(self) -> None:
        r = self.run_kubectl("create", "namespace", self.ns)
        expect(r.returncode == 0, f"create namespace {self.ns}: {r.stderr}")
        r_sa = self.run_kubectl("create", "serviceaccount", "default", "-n", self.ns)
        expect(r_sa.returncode == 0, f"create default SA in {self.ns}: {r_sa.stderr}")

    def _create_pod(
        self,
        name: str,
        containers: list[dict],
        *,
        node_name: str | None = None,
        labels: dict[str, str] | None = None,
        phase: str | None = "Running",
    ) -> dict:
        manifest = _pod_manifest(name, containers, node_name=node_name, labels=labels)
        r = self.run_kubectl("create", "-n", self.ns, "-f", "-", "-o", "json", stdin=manifest)
        expect(r.returncode == 0, f"create pod {name}: {r.stderr}")
        doc = json.loads(r.stdout)
        if phase is not None:
            now_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            c_statuses = [
                {
                    "name": c["name"],
                    "ready": True,
                    "restartCount": 0,
                    "image": c["image"],
                    "state": {"running": {"startedAt": now_s}},
                }
                for c in containers
            ]
            doc["status"] = {
                "phase": phase,
                "conditions": [{"type": "Ready", "status": "True"}],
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
    # Targeted exit-criteria tests
    # ------------------------------------------------------------------

    def test_01_exec_exit_codes_stdio_and_containers(self) -> str:
        ctrs = [
            {"name": "main", "image": "registry.k8s.io/pause:3.10.1"},
            {"name": "side", "image": "registry.k8s.io/pause:3.10.1"},
        ]
        self._create_pod("ep-main", ctrs, node_name=self.server.node_name)
        self._create_pod("ep-spdy-node", ctrs, node_name=self.server.spdy_node_name)

        modes = self._transport_matrix("ep-main", "ep-spdy-node")
        for label, pod_name, transport, knode, env in modes:
            # Exact exit code 3 + strict stdout/stderr separation when -t is false.
            self.server.clear_requests()
            r = self.run_kubectl(
                "exec",
                "-n",
                self.ns,
                pod_name,
                "-c",
                "main",
                "--",
                "sh",
                "-c",
                "echo out-only; echo err-only >&2; exit 3",
                extra_env=env,
                verbose=True,
            )
            expect(
                r.returncode == 3,
                f"[{label}] expected exact rc=3, got rc={r.returncode} out={r.stdout!r} err={r.stderr!r}",
            )
            expect(
                r.stdout.splitlines() == ["out-only"],
                f"[{label}] stdout/stderr separation failed: stdout={r.stdout!r}",
            )
            clean_err = strip_klog(r.stderr)
            expect(
                "err-only" in clean_err and "exit code 3" in clean_err,
                f"[{label}] unexpected stderr: {clean_err!r}",
            )
            self._assert_transport(
                stderr=r.stderr,
                reqs=self.server.get_requests(),
                pod_name=pod_name,
                subresource="exec",
                want_transport=transport,
                kubelet_node=knode,
                context=f"exec-rc-3/{label}",
            )

            # Missing binary over upgraded channel (clean non-zero rc, no timeout, no fallback).
            self.server.clear_requests()
            r_nf = self.run_kubectl(
                "exec",
                "-n",
                self.ns,
                pod_name,
                "-c",
                "main",
                "--",
                "/no/such/binary",
                extra_env=env,
                verbose=True,
            )
            expect_fail(r_nf, f"exec-not-found-binary/{label}")
            self._assert_transport(
                stderr=r_nf.stderr,
                reqs=self.server.get_requests(),
                pod_name=pod_name,
                subresource="exec",
                want_transport=transport,
                kubelet_node=knode,
                context=f"exec-not-found-binary/{label}",
            )

            # Multi-container `-c side` selection.
            self.server.clear_requests()
            r_side = self.run_kubectl(
                "exec",
                "-n",
                self.ns,
                pod_name,
                "-c",
                "side",
                "--",
                "sh",
                "-c",
                "echo ctr=$RK_CONTAINER",
                extra_env=env,
                verbose=True,
            )
            expect(r_side.returncode == 0, f"[{label}] -c side failed: {r_side.stderr}")
            expect(
                r_side.stdout.splitlines() == ["ctr=side"],
                f"[{label}] unexpected -c side output: {r_side.stdout!r}",
            )
            self._assert_transport(
                stderr=r_side.stderr,
                reqs=self.server.get_requests(),
                pod_name=pod_name,
                subresource="exec",
                want_transport=transport,
                kubelet_node=knode,
                context=f"exec-side/{label}",
            )

        # Default container selection on multi-container pod (omitting `-c`).
        r_def = self.run_kubectl(
            "exec",
            "-n",
            self.ns,
            "ep-main",
            "--",
            "sh",
            "-c",
            "echo ctr=$RK_CONTAINER",
        )
        expect(r_def.returncode == 0, f"default container exec failed: {r_def.stderr}")
        expect(r_def.stdout.splitlines() == ["ctr=main"], f"unexpected default output: {r_def.stdout!r}")
        expect(
            'Defaulted container "main"' in r_def.stderr,
            f"missing default container notice: {r_def.stderr!r}",
        )

        # Relative executable `./rel-tool`:
        # - When kernel mount-namespace isolation (`unshare -r -m`) is active,
        #   `./rel-tool` resolves relative to open CWD `cdir` and its `/tmp` write
        #   lands strictly in `cdir/tmp` (never host `/tmp`).
        # - When `unshare` is unavailable (fallback confinement), arbitrary
        #   container-local executables are rejected cleanly rather than running
        #   unconfined.
        cdir_main = self.server.kubelet_exec_root / self.ns / "ep-main" / "main"
        cdir_main.mkdir(parents=True, exist_ok=True)
        rel_probe = f"rk-rel-{os.getpid()}-{secrets.token_hex(6)}-{self.slug}.txt"
        host_rel_probe = Path("/tmp") / rel_probe
        confined_rel_probe = cdir_main / "tmp" / rel_probe
        expect(
            not host_rel_probe.exists(),
            f"unique host /tmp probe unexpectedly exists before ./rel-tool: {host_rel_probe}",
        )
        rel_tool = cdir_main / "rel-tool"
        rel_tool.write_text(
            f"#!/bin/sh\necho rel-tool-ok\necho confined > /tmp/{rel_probe}\n",
            encoding="utf-8",
        )
        rel_tool.chmod(0o755)
        r_rel = self.run_kubectl("exec", "-n", self.ns, "ep-main", "-c", "main", "--", "./rel-tool")
        if self.server.exec_mount_namespace:
            expect(
                r_rel.returncode == 0 and r_rel.stdout.splitlines() == ["rel-tool-ok"],
                f"relative executable ./rel-tool failed under unshare: "
                f"rc={r_rel.returncode} out={r_rel.stdout!r} err={r_rel.stderr!r}",
            )
            expect(
                confined_rel_probe.is_file() and not host_rel_probe.exists(),
                f"./rel-tool /tmp isolation failed: confined={confined_rel_probe.exists()} "
                f"host={host_rel_probe.exists()}",
            )
            confined_rel_probe.unlink(missing_ok=True)
            rel_detail = "./rel-tool unshare-confined exec"
        else:
            expect_fail(r_rel, "relative executable ./rel-tool fallback rejection")
            expect(
                "mount-namespace" in r_rel.stderr or "unshare" in r_rel.stderr,
                f"expected mount-namespace confinement error for ./rel-tool, got: {r_rel.stderr!r}",
            )
            expect(
                not host_rel_probe.exists(),
                f"./rel-tool wrote host /tmp under fallback: {host_rel_probe}",
            )
            rel_detail = "./rel-tool fallback-rejected"

        # Live proof that the SPDY-only kubelet genuinely rejects WebSocket upgrades with 400:
        # register a temporary probe node pointing at `spdy_kubelet_port` WITH
        # `ExtendWebSocketsToKubelet` declared, verify the kubelet rejects WS with 400.
        probe_node = f"worker-spdy-ws-probe-{self.slug}"
        probe_pod = "ep-spdy-ws-reject-probe"
        r_pn = self.run_kubectl(
            "create",
            "-f",
            "-",
            "-o",
            "json",
            stdin={"apiVersion": "v1", "kind": "Node", "metadata": {"name": probe_node}},
        )
        expect(r_pn.returncode == 0, f"create probe node failed: {r_pn.stderr}")
        pn_doc = json.loads(r_pn.stdout)
        pn_doc["status"] = {
            "addresses": [
                {"type": "InternalIP", "address": "127.0.0.1"},
                {"type": "Hostname", "address": probe_node},
            ],
            "daemonEndpoints": {"kubeletEndpoint": {"Port": self.server.spdy_kubelet_port}},
            "declaredFeatures": ["ExtendWebSocketsToKubelet"],
            "conditions": [{"type": "Ready", "status": "True"}],
        }
        r_pns = self.run_kubectl(
            "replace", "--subresource=status", "-f", "-", "-o", "json", stdin=pn_doc
        )
        expect(r_pns.returncode == 0, f"update probe node status failed: {r_pns.stderr}")
        self._create_pod(
            probe_pod,
            [{"name": "main", "image": "registry.k8s.io/pause:3.10.1"}],
            node_name=probe_node,
        )
        self.server.clear_requests()
        self.run_kubectl("exec", "-n", self.ns, probe_pod, "-c", "main", "--", "true")
        kreqs_probe = self.server.get_kubelet_requests()
        ws_400 = [
            q
            for q in kreqs_probe
            if q.get("node") == self.server.spdy_node_name
            and str(q.get("request_upgrade", "")).lower() == "websocket"
            and q.get("status") == 400
        ]
        expect(
            bool(ws_400),
            f"expected SPDY-only kubelet to reject WebSocket upgrade with 400, got: {kreqs_probe!r}",
        )
        self.run_kubectl("delete", "pod", "-n", self.ns, probe_pod)
        self.run_kubectl("delete", "node", probe_node)

        labels = "+".join(m[0] for m in modes)
        return (
            f"exit=3, stdout/stderr split, missing binary, -c side, default container, "
            f"{rel_detail}, SPDY-only kubelet 400 WS rejection OK ({labels})"
        )

    def test_02_exec_stdin_half_close(self) -> str:
        modes = self._transport_matrix("ep-main", "ep-spdy-node")
        for label, pod_name, transport, knode, env in modes:
            self.server.clear_requests()
            r = self.run_kubectl(
                "exec",
                "-i",
                "-n",
                self.ns,
                pod_name,
                "-c",
                "main",
                "--",
                "sh",
                "-c",
                "cat; echo EOF-SEEN; echo STDERR-AFTER-EOF >&2",
                stdin="alpha\nbeta\ngamma\n",
                extra_env=env,
                verbose=True,
            )
            expect(r.returncode == 0, f"[{label}] stdin half-close failed (rc={r.returncode}): {r.stderr}")
            expect(
                r.stdout.splitlines() == ["alpha", "beta", "gamma", "EOF-SEEN"],
                f"[{label}] unexpected stdin half-close stdout: {r.stdout!r}",
            )
            clean_err = strip_klog(r.stderr)
            expect(
                "STDERR-AFTER-EOF" in clean_err,
                f"[{label}] missing stderr after EOF: {clean_err!r}",
            )
            self._assert_transport(
                stderr=r.stderr,
                reqs=self.server.get_requests(),
                pod_name=pod_name,
                subresource="exec",
                want_transport=transport,
                kubelet_node=knode,
                context=f"exec-stdin-half-close/{label}",
            )
        labels = "+".join(m[0] for m in modes)
        return f"stdin half-close (`cat; echo EOF-SEEN`) + stderr split OK ({labels})"

    def test_03_exec_tty_resize_and_exit_code(self) -> str:
        modes = self._transport_matrix("ep-main", "ep-spdy-node")
        for label, pod_name, transport, knode, env in modes:
            # 1. Real PTY initial size + exact non-zero exit code 3.
            self.server.clear_requests()
            r_rc = self.run_pty_kubectl(
                "exec",
                "-it",
                "-n",
                self.ns,
                pod_name,
                "-c",
                "main",
                "--",
                "sh",
                "-c",
                "sleep 0.5; stty size; exit 3",
                size=(40, 120),
                extra_env=env,
                verbose=True,
                timeout=20.0,
            )
            expect(
                r_rc.returncode == 3,
                f"[{label}] PTY exec expected exact rc=3, got rc={r_rc.returncode} "
                f"out={r_rc.stdout!r} err={strip_klog(r_rc.stderr)!r}",
            )
            expect(
                "40 120" in r_rc.stdout,
                f"[{label}] PTY exec missing initial '40 120': {r_rc.stdout!r}",
            )
            self._assert_transport(
                stderr=r_rc.stderr,
                reqs=self.server.get_requests(),
                pod_name=pod_name,
                subresource="exec",
                want_transport=transport,
                kubelet_node=knode,
                context=f"exec-tty-rc3/{label}",
            )

            # 2. Live PTY resize (40x120 -> 50x100 via TIOCSWINSZ + SIGWINCH)
            #    verifying BOTH `stty size` update AND remote SIGWINCH trap!
            self.server.clear_requests()
            r_rsz = self.run_pty_kubectl(
                "exec",
                "-it",
                "-n",
                self.ns,
                pod_name,
                "-c",
                "main",
                "--",
                "sh",
                "-c",
                'got=0; trap "got=1" WINCH; sleep 0.6; stty size; sleep 1.6; stty size; echo "winch=$got"',
                size=(40, 120),
                resize_to=(50, 100),
                resize_after=1.2,
                extra_env=env,
                verbose=True,
                timeout=25.0,
            )
            expect(
                r_rsz.returncode == 0,
                f"[{label}] PTY resize failed (rc={r_rsz.returncode}): "
                f"out={r_rsz.stdout!r} err={strip_klog(r_rsz.stderr)!r}",
            )
            expect(
                "40 120" in r_rsz.stdout and "50 100" in r_rsz.stdout and "winch=1" in r_rsz.stdout,
                f"[{label}] PTY resize did not observe 40x120 -> 50x100 + SIGWINCH: {r_rsz.stdout!r}",
            )
            self._assert_transport(
                stderr=r_rsz.stderr,
                reqs=self.server.get_requests(),
                pod_name=pod_name,
                subresource="exec",
                want_transport=transport,
                kubelet_node=knode,
                context=f"exec-tty-resize/{label}",
            )
        labels = "+".join(m[0] for m in modes)
        return f"PTY 40x120->50x100 resize + SIGWINCH + exact rc=3 OK ({labels})"

    def test_04_cp_100mib_roundtrip(self) -> str:
        src_path = self.workdir / "big-100mib.bin"
        dst_path = self.workdir / "big-100mib-back.bin"
        # Exercise full 100 MiB round-trip across ALL transports on EVERY pinned
        # kubectl version (including ws-to-spdy translation on 1.36, 1.37, AND 1.38!).
        cp_modes = self._transport_matrix("ep-main", "ep-spdy-node")

        timings: list[str] = []
        try:
            expected_sha = _write_random_file(src_path, HUNDRED_MIB, seed=42 + self.minor)
            src_len = src_path.stat().st_size
            expect(src_len == HUNDRED_MIB, f"expected {HUNDRED_MIB} B source, got {src_len}")

            for label, pod_name, transport, knode, env in cp_modes:
                t0 = time.monotonic()
                remote_name = (
                    f"rk-cp-{os.getpid()}-{secrets.token_hex(6)}-{self.slug}-{label}.bin"
                )
                remote_path = f"/tmp/{remote_name}"
                host_tmp_path = Path("/tmp") / remote_name
                confined_path = (
                    self.server.kubelet_exec_root
                    / self.ns
                    / pod_name
                    / "main"
                    / "tmp"
                    / remote_name
                )
                expect(
                    not host_tmp_path.exists(),
                    f"[{label}] unique host /tmp path unexpectedly exists before cp: {host_tmp_path}",
                )

                # Upload 100 MiB to `/tmp/<remote_name>` and verify it lands inside
                # `cdir/tmp/<remote_name>` rather than host `/tmp/<remote_name>`.
                self.server.clear_requests()
                r_up = self.run_kubectl(
                    "cp",
                    str(src_path),
                    f"{self.ns}/{pod_name}:{remote_path}",
                    "-c",
                    "main",
                    extra_env=env,
                    verbose=True,
                    timeout=180,
                )
                expect(
                    r_up.returncode == 0,
                    f"[{label}] cp upload 100 MiB failed (rc={r_up.returncode}): {strip_klog(r_up.stderr)}",
                )
                self._assert_transport(
                    stderr=r_up.stderr,
                    reqs=self.server.get_requests(),
                    pod_name=pod_name,
                    subresource="exec",
                    want_transport=transport,
                    kubelet_node=knode,
                    context=f"cp-upload-100mib/{label}",
                )
                expect(
                    not host_tmp_path.exists(),
                    f"[{label}] cp escaped container root and wrote host {host_tmp_path}",
                )
                expect(
                    confined_path.is_file() and confined_path.stat().st_size == HUNDRED_MIB,
                    f"[{label}] expected confined file {confined_path} ({HUNDRED_MIB} B), "
                    f"exists={confined_path.exists()}",
                )

                # Verify remote byte length & SHA-256 via kubectl exec on `/tmp/<remote_name>`.
                r_sha = self.run_kubectl(
                    "exec",
                    "-n",
                    self.ns,
                    pod_name,
                    "-c",
                    "main",
                    "--",
                    "sh",
                    "-c",
                    f"wc -c < {remote_path} && sha256sum {remote_path}",
                    extra_env=env,
                    timeout=60,
                )
                expect(r_sha.returncode == 0, f"[{label}] remote sha256sum failed: {r_sha.stderr}")
                sha_lines = [ln.strip() for ln in r_sha.stdout.splitlines() if ln.strip()]
                expect(
                    len(sha_lines) >= 2
                    and sha_lines[0] == str(HUNDRED_MIB)
                    and sha_lines[1].split()[0] == expected_sha,
                    f"[{label}] remote size/sha mismatch: got {sha_lines!r}, want {HUNDRED_MIB}/{expected_sha}",
                )

                # Download 100 MiB back from `/tmp/<remote_name>`.
                if dst_path.exists():
                    dst_path.unlink()
                self.server.clear_requests()
                r_dn = self.run_kubectl(
                    "cp",
                    f"{self.ns}/{pod_name}:{remote_path}",
                    str(dst_path),
                    "-c",
                    "main",
                    extra_env=env,
                    verbose=True,
                    timeout=180,
                )
                expect(
                    r_dn.returncode == 0,
                    f"[{label}] cp download 100 MiB failed (rc={r_dn.returncode}): {strip_klog(r_dn.stderr)}",
                )
                self._assert_transport(
                    stderr=r_dn.stderr,
                    reqs=self.server.get_requests(),
                    pod_name=pod_name,
                    subresource="exec",
                    want_transport=transport,
                    kubelet_node=knode,
                    context=f"cp-download-100mib/{label}",
                )

                got_len, got_sha = _sha256_file(dst_path)
                expect(
                    got_len == HUNDRED_MIB and got_sha == expected_sha,
                    f"[{label}] downloaded 100 MiB mismatch: len={got_len} sha={got_sha} "
                    f"want len={HUNDRED_MIB} sha={expected_sha}",
                )

                # Delete remote & downloaded copies promptly to keep temp disk bounded.
                dst_path.unlink(missing_ok=True)
                self.run_kubectl(
                    "exec", "-n", self.ns, pod_name, "-c", "main", "--", "rm", "-f", remote_path
                )
                expect(not confined_path.exists(), f"[{label}] rm -f {remote_path} left {confined_path}")
                timings.append(f"{label}={time.monotonic() - t0:.2f}s")
        finally:
            src_path.unlink(missing_ok=True)
            dst_path.unlink(missing_ok=True)

        return f"100 MiB ({HUNDRED_MIB} B) confined /tmp byte-identical SHA-256 round-trip OK ({', '.join(timings)})"

    def test_05_attach_pipe_and_tty(self) -> str:
        # 1. Non-TTY multi-container attach pod with genuine in-memory session state
        #    (`pid=$$`, `seq`, `token`) to prove Attach #2 reattaches to the EXACT
        #    same running OS process with persisted in-memory state after detach!
        pipe_script = (
            'pid=$$; seq=0; token=unset; '
            'echo "ready-$RK_CONTAINER pid=$pid"; '
            'while IFS= read -r l; do '
            '  seq=$((seq + 1)); '
            '  case "$l" in '
            '    SET\\ *) token="${l#SET }"; echo "out:set pid=$pid seq=$seq token=$token" ;; '
            '    GET) echo "out:get pid=$pid seq=$seq token=$token" ;; '
            '    *) echo "out:$l pid=$pid seq=$seq token=$token" ;; '
            '  esac; '
            '  echo "err:$l seq=$seq" >&2; '
            '  [ "$l" = "quit" ] && exit 0; '
            'done'
        )
        pipe_ctrs = [
            {
                "name": "main",
                "image": "registry.k8s.io/pause:3.10.1",
                "command": ["sh", "-c", pipe_script],
                "stdin": True,
                "tty": False,
            },
            {
                "name": "side",
                "image": "registry.k8s.io/pause:3.10.1",
                "command": ["sh", "-c", pipe_script],
                "stdin": True,
                "tty": False,
            },
        ]
        self._create_pod("ep-attach-pipe", pipe_ctrs, node_name=self.server.node_name)
        self._create_pod("ep-attach-spdy", pipe_ctrs, node_name=self.server.spdy_node_name)

        # Attach #1 (WebSocket v5) to main: establish in-memory state (`SET alpha-42`),
        # verify stdout & stderr split, capture PID, then detach cleanly.
        self.server.clear_requests()
        r_ws = self.run_attach_pipe(
            "attach",
            "-i",
            "-n",
            self.ns,
            "ep-attach-pipe",
            "-c",
            "main",
            send_chunks=[b"SET alpha-42\n", b"ping-ws\n"],
            wait_stdout=b"out:ping-ws ",
            wait_stderr=b"err:ping-ws seq=2\n",
            expect_exit=False,
        )
        m_pid = re.search(r"out:set pid=(\d+) seq=1 token=alpha-42", r_ws.stdout)
        expect(
            m_pid is not None and "ready-main pid=" in r_ws.stdout,
            f"attach-pipe/ws missing stateful SET output: {r_ws.stdout!r}",
        )
        first_pid = m_pid.group(1)  # type: ignore[union-attr]
        expect(
            f"out:ping-ws pid={first_pid} seq=2 token=alpha-42" in r_ws.stdout,
            f"attach-pipe/ws missing seq=2 output: {r_ws.stdout!r}",
        )
        expect(
            "err:ping-ws" not in r_ws.stdout and "err:ping-ws seq=2" in strip_klog(r_ws.stderr),
            f"attach-pipe/ws stderr split failed: out={r_ws.stdout!r} err={strip_klog(r_ws.stderr)!r}",
        )
        self._assert_transport(
            stderr=r_ws.stderr,
            reqs=self.server.get_requests(),
            pod_name="ep-attach-pipe",
            subresource="attach",
            want_transport="websocket",
            kubelet_node=self.server.node_name,
            context="attach-pipe/ws",
        )

        # Attach #2 to the SAME running container (forced SPDY on <= 1.37, or WS on 1.38):
        # query in-memory state (`GET`) + `quit`, verify EXACT same PID and persisted state!
        second_env = SPDY_ENV if self.minor <= SPDY_MAX_MINOR else {}
        second_transport = "spdy" if self.minor <= SPDY_MAX_MINOR else "websocket"
        self.server.clear_requests()
        r_spdy = self.run_attach_pipe(
            "attach",
            "-i",
            "-n",
            self.ns,
            "ep-attach-pipe",
            "-c",
            "main",
            send_chunks=[b"GET\n", b"quit\n"],
            wait_stdout=b"out:quit ",
            wait_stderr=b"err:GET seq=3\n",
            expect_exit=True,
            extra_env=second_env,
        )
        expect(
            r_spdy.returncode == 0,
            f"attach-pipe/second expected clean exit rc=0, got rc={r_spdy.returncode} "
            f"out={r_spdy.stdout!r} err={strip_klog(r_spdy.stderr)!r}",
        )
        expect(
            f"out:get pid={first_pid} seq=3 token=alpha-42" in r_spdy.stdout
            and f"out:quit pid={first_pid} seq=4 token=alpha-42" in r_spdy.stdout,
            f"attach-pipe/second did not preserve PID={first_pid} and in-memory state: {r_spdy.stdout!r}",
        )
        self._assert_transport(
            stderr=r_spdy.stderr,
            reqs=self.server.get_requests(),
            pod_name="ep-attach-pipe",
            subresource="attach",
            want_transport=second_transport,
            kubelet_node=self.server.node_name,
            context=f"attach-pipe/{second_transport}",
        )

        # Attach to `-c side` + WS->SPDY translated node `ep-attach-spdy`.
        r_side = self.run_attach_pipe(
            "attach",
            "-i",
            "-n",
            self.ns,
            "ep-attach-pipe",
            "-c",
            "side",
            send_chunks=[b"quit\n"],
            wait_stdout=b"out:quit ",
            expect_exit=True,
        )
        expect(
            r_side.returncode == 0 and "ready-side pid=" in r_side.stdout,
            f"attach -c side failed: rc={r_side.returncode} out={r_side.stdout!r}",
        )

        self.server.clear_requests()
        r_tr = self.run_attach_pipe(
            "attach",
            "-i",
            "-n",
            self.ns,
            "ep-attach-spdy",
            "-c",
            "main",
            send_chunks=[b"via-translate\n", b"quit\n"],
            wait_stdout=b"out:quit ",
            wait_stderr=b"err:via-translate seq=1\n",
            expect_exit=True,
        )
        expect(
            r_tr.returncode == 0 and "out:via-translate " in r_tr.stdout,
            f"attach ws-to-spdy failed: rc={r_tr.returncode} out={r_tr.stdout!r}",
        )
        self._assert_transport(
            stderr=r_tr.stderr,
            reqs=self.server.get_requests(),
            pod_name="ep-attach-spdy",
            subresource="attach",
            want_transport="websocket",
            kubelet_node=self.server.spdy_node_name,
            context="attach-pipe/ws-to-spdy",
        )

        # 2. Live TTY attach (`-it`) with PTY resize + interactive commands + clean exit
        #    over WS, forced SPDY (<= 1.37), AND WS->SPDY translation on ALL 3 slots!
        tty_script = (
            'while IFS= read -r l; do '
            '  case "$l" in '
            '    size) stty size ;; '
            '    done) echo "BYE-TTY"; exit 0 ;; '
            '  esac; '
            'done'
        )
        tty_modes: list[tuple[str, str, str, str, dict[str, str]]] = [
            ("ws", "ep-attach-tty-ws", "websocket", self.server.node_name, {}),
        ]
        if self.minor <= SPDY_MAX_MINOR:
            tty_modes.append(("spdy", "ep-attach-tty-spdy", "spdy", self.server.node_name, SPDY_ENV))
        tty_modes.append(("ws-to-spdy", "ep-attach-tty-tr", "websocket", self.server.spdy_node_name, {}))

        for label, pod_name, transport, knode, env in tty_modes:
            self._create_pod(
                pod_name,
                [
                    {
                        "name": "main",
                        "image": "registry.k8s.io/pause:3.10.1",
                        "command": ["sh", "-c", tty_script],
                        "stdin": True,
                        "tty": True,
                    }
                ],
                node_name=knode,
            )
            self.server.clear_requests()
            r_tty = self.run_pty_kubectl(
                "attach",
                "-it",
                "-n",
                self.ns,
                pod_name,
                "-c",
                "main",
                size=(40, 120),
                resize_to=(55, 110),
                resize_after=1.2,
                stdin_steps=[
                    (0.7, b"size\n"),
                    (1.8, b"size\n"),
                    (2.2, b"done\n"),
                ],
                extra_env=env,
                verbose=True,
                timeout=20.0,
            )
            expect(
                r_tty.returncode == 0,
                f"attach-tty/{label} expected rc=0, got rc={r_tty.returncode} "
                f"out={r_tty.stdout!r} err={strip_klog(r_tty.stderr)!r}",
            )
            expect(
                "40 120" in r_tty.stdout and "55 110" in r_tty.stdout and "BYE-TTY" in r_tty.stdout,
                f"attach-tty/{label} missing resize/bye output: {r_tty.stdout!r}",
            )
            self._assert_transport(
                stderr=r_tty.stderr,
                reqs=self.server.get_requests(),
                pod_name=pod_name,
                subresource="attach",
                want_transport=transport,
                kubelet_node=knode,
                context=f"attach-tty/{label}",
            )

        tty_labels = "+".join(m[0] for m in tty_modes)
        return (
            f"attach -i (stdout/stderr split, stateful reattach pid={first_pid}, -c side, "
            f"ws+spdy+translate) + attach -it PTY resize OK ({tty_labels})"
        )

    def test_06_error_paths_and_rbac(self) -> str:
        # 1. Missing pod -> 404
        self.server.clear_requests()
        r_404 = self.run_kubectl("exec", "-n", self.ns, "no-such-pod", "--", "true")
        expect_fail(r_404, "exec missing pod")
        expect('pods "no-such-pod" not found' in r_404.stderr, f"unexpected 404 stderr: {r_404.stderr!r}")

        # 2. Unknown container -> 400
        r_bad_c = self.run_kubectl("exec", "-n", self.ns, "ep-main", "-c", "nonexistent", "--", "true")
        expect_fail(r_bad_c, "exec unknown container")
        expect(
            "container nonexistent is not valid for pod ep-main" in r_bad_c.stderr,
            f"unexpected unknown-container stderr: {r_bad_c.stderr!r}",
        )

        # 3. Unscheduled / pending pod -> 400 ("does not have a host assigned")
        self._create_pod(
            "ep-pending-local",
            [{"name": "main", "image": "registry.k8s.io/pause:3.10.1"}],
            node_name=None,
            phase=None,
        )
        r_pend = self.run_kubectl("exec", "-n", self.ns, "ep-pending-local", "--", "true")
        expect_fail(r_pend, "exec unscheduled pod")
        expect(
            "does not have a host assigned" in r_pend.stderr,
            f"unexpected pending pod stderr: {r_pend.stderr!r}",
        )

        # 4. RBAC `pods/exec` and `pods/attach` enforcement:
        #    WebSocket GET requires BOTH `get` AND `create`
        #    (`AuthorizePodWebsocketUpgradeCreatePermission`).
        ro_kc = self.server.readonly_kubeconfig

        def set_reader_rules(rules: list[dict]) -> None:
            role_doc = {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "exec-tester-role", "namespace": self.ns},
                "rules": rules,
            }
            binding_doc = {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": "exec-tester-binding", "namespace": self.ns},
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
                    "name": "exec-tester-role",
                },
            }
            r_app = self.run_kubectl(
                "apply",
                "-n",
                self.ns,
                "-f",
                "-",
                stdin={"apiVersion": "v1", "kind": "List", "items": [role_doc, binding_doc]},
            )
            expect(r_app.returncode == 0, f"apply reader RBAC failed: {r_app.stderr}")
            self.server.sync_rbac()

        def expect_ws_403_no_upgrade(reqs: list[dict], pod_name: str, sub: str, ctx: str) -> None:
            want_path = f"/api/v1/namespaces/{self.ns}/pods/{pod_name}/{sub}"
            got = [
                q for q in reqs if urlsplit(str(q.get("target") or "")).path == want_path
            ]
            ws_get_403 = [
                q
                for q in got
                if q.get("method") == "GET"
                and str(q.get("request_upgrade", "")).lower() == "websocket"
                and q.get("status") == 403
            ]
            any_101 = [q for q in got if q.get("status") == 101]
            expect(
                bool(ws_get_403) and not any_101,
                f"{ctx}: expected WebSocket GET 403 and zero 101 on {want_path}, got: {got!r}",
            )

        # Step A: Only `pods` `get` (no `pods/exec`) -> 403 Forbidden.
        set_reader_rules([{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}])
        self.server.clear_requests()
        r_no_exec = self.run_kubectl(
            "exec", "-n", self.ns, "ep-main", "-c", "main", "--", "true", kubeconfig=ro_kc
        )
        expect_fail(r_no_exec, "RBAC pods/exec without grant")
        expect("Forbidden" in r_no_exec.stderr or "forbidden" in r_no_exec.stderr, r_no_exec.stderr)
        expect_ws_403_no_upgrade(self.server.get_requests(), "ep-main", "exec", "RBAC no pods/exec")

        # Step B: `pods/exec` `get` ONLY (missing `create`) -> WebSocket GET MUST be 403!
        set_reader_rules(
            [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]},
                {"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["get"]},
            ]
        )
        self.server.clear_requests()
        r_get_only = self.run_kubectl(
            "exec", "-n", self.ns, "ep-main", "-c", "main", "--", "true", kubeconfig=ro_kc
        )
        expect_fail(r_get_only, "RBAC pods/exec get-only")
        expect("Forbidden" in r_get_only.stderr or "forbidden" in r_get_only.stderr, r_get_only.stderr)
        expect_ws_403_no_upgrade(
            self.server.get_requests(), "ep-main", "exec", "RBAC pods/exec get-only"
        )

        # Step C: `pods/exec` `create` ONLY (missing `get`) -> WebSocket GET MUST
        #         be rejected with 403; kubectl's FallbackExecutor then falls back
        #         to SPDY POST (which only requires `create`) and succeeds with 101!
        set_reader_rules(
            [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]},
                {"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]},
            ]
        )
        self.server.clear_requests()
        r_create_ws = self.run_kubectl(
            "exec",
            "-n",
            self.ns,
            "ep-main",
            "-c",
            "main",
            "--",
            "echo",
            "spdy-fallback-ok",
            kubeconfig=ro_kc,
            verbose=True,
        )
        reqs_c = self.server.get_requests()
        want_exec_path = f"/api/v1/namespaces/{self.ns}/pods/ep-main/exec"
        get_403 = [
            q
            for q in reqs_c
            if urlsplit(str(q.get("target") or "")).path == want_exec_path
            and q.get("method") == "GET"
            and q.get("status") == 403
            and str(q.get("request_upgrade", "")).lower() == "websocket"
        ]
        expect(
            bool(get_403),
            f"RBAC create-only: expected WebSocket GET 403 on {want_exec_path}, got {reqs_c!r}",
        )
        post_101 = [
            q
            for q in reqs_c
            if urlsplit(str(q.get("target") or "")).path == want_exec_path
            and q.get("method") == "POST"
            and q.get("status") == 101
            and str(q.get("response_upgrade", "")).upper() == "SPDY/3.1"
        ]
        expect(
            r_create_ws.returncode == 0
            and "spdy-fallback-ok" in r_create_ws.stdout
            and bool(post_101),
            f"RBAC create-only: expected SPDY POST fallback 101 after WS GET 403, "
            f"got rc={r_create_ws.returncode} out={r_create_ws.stdout!r} reqs={reqs_c!r}",
        )
        ev_c = transport_evidence(r_create_ws.stderr)
        expect(
            ev_c["fallback"] is True and ev_c["negotiated"] == "spdy",
            f"RBAC create-only: expected client fallback to spdy, got {ev_c!r}",
        )
        if self.minor <= SPDY_MAX_MINOR:
            # Explicit forced SPDY POST succeeds directly with create-only (no fallback).
            self.server.clear_requests()
            r_create_spdy = self.run_kubectl(
                "exec",
                "-n",
                self.ns,
                "ep-main",
                "-c",
                "main",
                "--",
                "echo",
                "spdy-create-ok",
                kubeconfig=ro_kc,
                extra_env=SPDY_ENV,
                verbose=True,
            )
            expect(r_create_spdy.returncode == 0, f"SPDY create-only failed: {r_create_spdy.stderr}")
            expect("spdy-create-ok" in r_create_spdy.stdout, r_create_spdy.stdout)
            self._assert_transport(
                stderr=r_create_spdy.stderr,
                reqs=self.server.get_requests(),
                pod_name="ep-main",
                subresource="exec",
                want_transport="spdy",
                kubelet_node=self.server.node_name,
                context="RBAC pods/exec create-only forced SPDY",
            )

        # Step D: `pods/exec` `get` + `create` -> WebSocket v5 succeeds (101, rc=0)!
        #         Meanwhile `pods/attach` is still 403!
        set_reader_rules(
            [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]},
                {"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["get", "create"]},
            ]
        )
        self.server.clear_requests()
        r_ws_ok = self.run_kubectl(
            "exec",
            "-n",
            self.ns,
            "ep-main",
            "-c",
            "main",
            "--",
            "echo",
            "rbac-ws-ok",
            kubeconfig=ro_kc,
            verbose=True,
        )
        expect(r_ws_ok.returncode == 0, f"RBAC pods/exec get+create failed: {r_ws_ok.stderr}")
        expect(r_ws_ok.stdout.splitlines() == ["rbac-ws-ok"], r_ws_ok.stdout)
        self._assert_transport(
            stderr=r_ws_ok.stderr,
            reqs=self.server.get_requests(),
            pod_name="ep-main",
            subresource="exec",
            want_transport="websocket",
            kubelet_node=self.server.node_name,
            context="RBAC pods/exec get+create",
        )

        # Full 4-state RBAC matrix for `pods/attach`:
        #   A) no grant -> 403 (WS GET 403, zero 101)
        #   B) `get`-only -> 403 (WS GET 403, zero 101)
        #   C) `create`-only -> WS GET 403 + SPDY POST fallback 101 (+ forced SPDY POST on <= 1.37)
        #   D) `get`+`create` -> WS GET 101 (zero fallback)
        self._create_pod(
            "ep-rbac-attach",
            [
                {
                    "name": "main",
                    "image": "registry.k8s.io/pause:3.10.1",
                    "command": ["sh", "-c", "echo rbac-attach-ok; exit 0"],
                    "stdin": True,
                    "tty": False,
                }
            ],
            node_name=self.server.node_name,
        )
        want_attach_path = f"/api/v1/namespaces/{self.ns}/pods/ep-rbac-attach/attach"

        # Attach Step A: no `pods/attach` grant -> 403
        self.server.clear_requests()
        r_att_deny = self.run_kubectl(
            "attach", "-n", self.ns, "ep-rbac-attach", "-c", "main", kubeconfig=ro_kc
        )
        expect_fail(r_att_deny, "RBAC pods/attach without grant")
        expect("Forbidden" in r_att_deny.stderr or "forbidden" in r_att_deny.stderr, r_att_deny.stderr)
        expect_ws_403_no_upgrade(
            self.server.get_requests(), "ep-rbac-attach", "attach", "RBAC no pods/attach"
        )

        # Attach Step B: `pods/attach` `get`-only -> 403 (WS GET 403, zero 101)
        set_reader_rules(
            [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]},
                {"apiGroups": [""], "resources": ["pods/attach"], "verbs": ["get"]},
            ]
        )
        self.server.clear_requests()
        r_att_get = self.run_kubectl(
            "attach", "-n", self.ns, "ep-rbac-attach", "-c", "main", kubeconfig=ro_kc
        )
        expect_fail(r_att_get, "RBAC pods/attach get-only")
        expect("Forbidden" in r_att_get.stderr or "forbidden" in r_att_get.stderr, r_att_get.stderr)
        expect_ws_403_no_upgrade(
            self.server.get_requests(), "ep-rbac-attach", "attach", "RBAC pods/attach get-only"
        )

        # Attach Step C: `pods/attach` `create`-only -> WS GET 403 + SPDY POST fallback 101
        set_reader_rules(
            [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]},
                {"apiGroups": [""], "resources": ["pods/attach"], "verbs": ["create"]},
            ]
        )
        self.server.clear_requests()
        r_att_create = self.run_kubectl(
            "attach", "-n", self.ns, "ep-rbac-attach", "-c", "main", kubeconfig=ro_kc, verbose=True
        )
        reqs_att_c = self.server.get_requests()
        att_get_403 = [
            q
            for q in reqs_att_c
            if urlsplit(str(q.get("target") or "")).path == want_attach_path
            and q.get("method") == "GET"
            and q.get("status") == 403
            and str(q.get("request_upgrade", "")).lower() == "websocket"
        ]
        expect(
            bool(att_get_403),
            f"RBAC pods/attach create-only: expected WS GET 403 on {want_attach_path}, got {reqs_att_c!r}",
        )
        att_post_101 = [
            q
            for q in reqs_att_c
            if urlsplit(str(q.get("target") or "")).path == want_attach_path
            and q.get("method") == "POST"
            and q.get("status") == 101
            and str(q.get("response_upgrade", "")).upper() == "SPDY/3.1"
        ]
        expect(
            r_att_create.returncode == 0
            and "rbac-attach-ok" in r_att_create.stdout
            and bool(att_post_101),
            f"RBAC pods/attach create-only: expected SPDY POST fallback 101 after WS GET 403, "
            f"got rc={r_att_create.returncode} out={r_att_create.stdout!r} reqs={reqs_att_c!r}",
        )
        ev_att_c = transport_evidence(r_att_create.stderr)
        expect(
            ev_att_c["fallback"] is True and ev_att_c["negotiated"] == "spdy",
            f"RBAC pods/attach create-only: expected client fallback to spdy, got {ev_att_c!r}",
        )
        if self.minor <= SPDY_MAX_MINOR:
            self.server.clear_requests()
            r_att_spdy = self.run_kubectl(
                "attach",
                "-n",
                self.ns,
                "ep-rbac-attach",
                "-c",
                "main",
                kubeconfig=ro_kc,
                extra_env=SPDY_ENV,
                verbose=True,
            )
            expect(
                r_att_spdy.returncode == 0 and "rbac-attach-ok" in r_att_spdy.stdout,
                f"RBAC pods/attach create-only forced SPDY failed: rc={r_att_spdy.returncode} "
                f"out={r_att_spdy.stdout!r} err={r_att_spdy.stderr!r}",
            )
            self._assert_transport(
                stderr=r_att_spdy.stderr,
                reqs=self.server.get_requests(),
                pod_name="ep-rbac-attach",
                subresource="attach",
                want_transport="spdy",
                kubelet_node=self.server.node_name,
                context="RBAC pods/attach create-only forced SPDY",
            )

        # Attach Step D: `pods/attach` `get`+`create` -> WebSocket v5 101, rc=0 (zero fallback)
        set_reader_rules(
            [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]},
                {"apiGroups": [""], "resources": ["pods/exec", "pods/attach"], "verbs": ["get", "create"]},
            ]
        )
        self.server.clear_requests()
        r_att_ok = self.run_kubectl(
            "attach", "-n", self.ns, "ep-rbac-attach", "-c", "main", kubeconfig=ro_kc, verbose=True
        )
        expect(r_att_ok.returncode == 0, f"RBAC pods/attach after grant failed: {r_att_ok.stderr}")
        expect("rbac-attach-ok" in r_att_ok.stdout, f"unexpected attach stdout: {r_att_ok.stdout!r}")
        self._assert_transport(
            stderr=r_att_ok.stderr,
            reqs=self.server.get_requests(),
            pod_name="ep-rbac-attach",
            subresource="attach",
            want_transport="websocket",
            kubelet_node=self.server.node_name,
            context="RBAC pods/attach get+create",
        )

        return "404 missing pod + 400 bad container + 400 pending pod + 4-state RBAC pods/exec & pods/attach 403/101 OK"

    def run_all(self) -> bool:
        self._ensure_namespace()
        tests = [
            ("exec-exit-codes-stdio-and-containers", self.test_01_exec_exit_codes_stdio_and_containers),
            ("exec-stdin-half-close", self.test_02_exec_stdin_half_close),
            ("exec-tty-resize-and-exit-code", self.test_03_exec_tty_resize_and_exit_code),
            ("cp-100mib-roundtrip", self.test_04_cp_100mib_roundtrip),
            ("attach-pipe-and-tty", self.test_05_attach_pipe_and_tty),
            ("error-paths-and-rbac", self.test_06_error_paths_and_rbac),
        ]
        for name, fn in tests:
            self.check(name, fn)
        return self.failed == 0


def _expected_exec_attach_cp_baseline(
    slots: list[str],
) -> tuple[frozenset[str], frozenset[str], dict[str, int]]:
    """Validate the independently pinned 6 apiserver-profile + 23 nodes-profile
    `GROUPS['exec-attach-cp']` step IDs (29 total) against
    `GROUPS['exec-attach-cp'].build()` and BOTH checked-in `control-plane` and
    `full-cluster` golden transcripts."""
    expect(
        len(EXPECTED_APISERVER_STEP_IDS) == 6
        and len(EXPECTED_NODES_STEP_IDS) == 23
        and EXPECTED_APISERVER_STEP_IDS.isdisjoint(EXPECTED_NODES_STEP_IDS),
        "frozen exec-attach-cp baseline must partition 6 apiserver + 23 nodes = 29 steps",
    )
    all_expected = EXPECTED_APISERVER_STEP_IDS | EXPECTED_NODES_STEP_IDS

    golden_rcs: dict[str, int] | None = None
    for slot in slots:
        minor = int(slot.split(".")[1])
        cp_path = GOLDEN_CONTROL_PLANE_DIR / f"kubectl-{slot}.json"
        expect(cp_path.is_file(), f"missing control-plane exec-attach-cp golden: {cp_path}")
        cp = json.loads(cp_path.read_text(encoding="utf-8"))
        cp_steps = cp.get("steps") or []
        cp_ids = [str(s.get("id", "")) for s in cp_steps]
        expect(
            len(cp_ids) == len(frozenset(cp_ids)) and frozenset(cp_ids) == all_expected,
            f"control-plane golden {cp_path.name} drifted from 29-step baseline",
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
            frozenset(cp_passed) == EXPECTED_APISERVER_STEP_IDS,
            f"control-plane golden {cp_path.name} pass set mismatch: {sorted(cp_passed)}",
        )
        expect(
            frozenset(cp_skipped) == EXPECTED_NODES_STEP_IDS,
            f"control-plane golden {cp_path.name} skip set mismatch: {sorted(cp_skipped)}",
        )
        if golden_rcs is None:
            golden_rcs = slot_rcs
        else:
            expect(
                slot_rcs == golden_rcs,
                f"control-plane golden {cp_path.name} rc map differs across slots: {slot_rcs} vs {golden_rcs}",
            )

        # Cross-check full-cluster golden: 29 pass for <= 1.37, 22 pass + 7 SPDY skips for >= 1.38.
        fc_path = GOLDEN_FULL_CLUSTER_DIR / f"kubectl-{slot}.json"
        expect(fc_path.is_file(), f"missing full-cluster exec-attach-cp golden: {fc_path}")
        fc = json.loads(fc_path.read_text(encoding="utf-8"))
        fc_steps = fc.get("steps") or []
        fc_ids = frozenset(str(s["id"]) for s in fc_steps)
        fc_passed = frozenset(str(s["id"]) for s in fc_steps if s.get("status") == "pass")
        fc_skipped = frozenset(str(s["id"]) for s in fc_steps if s.get("status") == "skip")
        expect(
            len(fc_steps) == 29 and fc_ids == all_expected,
            f"full-cluster golden {fc_path.name} drifted from 29 steps",
        )
        if minor <= SPDY_MAX_MINOR:
            expect(
                fc_passed == all_expected and not fc_skipped,
                f"full-cluster golden {fc_path.name} expected all 29 pass, got pass={len(fc_passed)} skip={len(fc_skipped)}",
            )
        else:
            expect(
                fc_passed == (all_expected - EXPECTED_SPDY_ONLY_STEP_IDS)
                and fc_skipped == EXPECTED_SPDY_ONLY_STEP_IDS,
                f"full-cluster golden {fc_path.name} unexpected 1.38 split: skip={sorted(fc_skipped)}",
            )

    if golden_rcs is None:
        raise AssertionError("no kubectl slots selected for exec-attach-cp baseline")

    group = GROUPS["exec-attach-cp"]
    built = group.build()
    built_ids = [s.id for s in built]
    expect(
        len(built_ids) == len(frozenset(built_ids)) and frozenset(built_ids) == all_expected,
        f"GROUPS['exec-attach-cp'].build() drifted from 29-step baseline: "
        f"missing={sorted(all_expected - frozenset(built_ids))} "
        f"extra={sorted(frozenset(built_ids) - all_expected)}",
    )
    built_api = frozenset(s.id for s in built if s.requires == API)
    built_nodes = frozenset(s.id for s in built if s.requires == NODES)
    expect(
        built_api == EXPECTED_APISERVER_STEP_IDS,
        f"GROUPS['exec-attach-cp'] API-profile steps drifted: {sorted(built_api)}",
    )
    expect(
        built_nodes == EXPECTED_NODES_STEP_IDS,
        f"GROUPS['exec-attach-cp'] NODES-profile steps drifted: {sorted(built_nodes)}",
    )
    return EXPECTED_APISERVER_STEP_IDS, EXPECTED_NODES_STEP_IDS, golden_rcs


def run_registered_exec_attach_cp_group(
    server: HarnessServer,
    slots: list[str],
    bins: dict[str, tuple[str, Path]],
    versions: dict,
    workdir: Path,
    guard: SignalGuard,
    *,
    verbose: bool = False,
) -> tuple[int, int, list[str]]:
    """Execute the repository's registered `exec-attach-cp` capability group
    from `tools/kubectl-skew-harness` (`--profile apiserver`) verbatim against
    the live `HarnessServer` for every selected kubectl slot."""
    group = GROUPS["exec-attach-cp"]
    expected_pass_ids, expected_skip_ids, golden_rcs = _expected_exec_attach_cp_baseline(slots)
    skew_work = workdir / "skew-exec-work"
    skew_out = workdir / "skew-exec-out"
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
        f"==> [test-kubectl-exec-attach-cp] running registered skew-harness group '{group.name}' "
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
        failures.append(f"skew-exec-attach-cp: expected {len(slots)} slot results, got {len(results)}")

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
            failures.append(f"{client_id} ({ver}) skew-exec-attach-cp missing transcript: {transcript_path}")
        else:
            transcript = json.loads(transcript_path.read_text(encoding="utf-8"))
            if transcript.get("error"):
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-exec-attach-cp prepare: {transcript['error']}")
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
                        failures.append(f"{client_id} ({ver}) skew-exec-attach-cp/{step_id}: {detail}")
                    elif step_id in passed_ids:
                        step_failures += 1
                        failures.append(f"{client_id} ({ver}) skew-exec-attach-cp/{step_id}: duplicate pass")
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
                    failures.append(f"{client_id} ({ver}) skew-exec-attach-cp/{step_id}: {detail}")
                elif status == "skip":
                    skipped_ids.add(step_id)
                    reason = str(step.get("reason") or step.get("skip_reason") or "").strip()
                    if step_id not in expected_skip_ids or reason != "profile lacks: controllers, nodes":
                        step_failures += 1
                        failures.append(
                            f"{client_id} ({ver}) skew-exec-attach-cp/{step_id}: unexpected skip (reason={reason!r})"
                        )
                else:
                    step_failures += 1
                    failures.append(
                        f"{client_id} ({ver}) skew-exec-attach-cp/{step_id}: unexpected status {status!r}"
                    )

            missing_pass = sorted(expected_pass_ids - passed_ids - failed_ids)
            if missing_pass:
                step_failures += len(missing_pass)
                failures.append(
                    f"{client_id} ({ver}) skew-exec-attach-cp missing expected apiserver step(s): {missing_pass}"
                )
            unexpected_pass = sorted(passed_ids - expected_pass_ids)
            if unexpected_pass:
                step_failures += len(unexpected_pass)
                failures.append(
                    f"{client_id} ({ver}) skew-exec-attach-cp unexpected passing step(s): {unexpected_pass}"
                )
            missing_skip = sorted(expected_skip_ids - skipped_ids)
            if missing_skip:
                step_failures += len(missing_skip)
                failures.append(
                    f"{client_id} ({ver}) skew-exec-attach-cp missing expected NODES-gated step(s): {missing_skip}"
                )

        passed += len(passed_ids & expected_pass_ids)
        if row.get("cleanup_errors"):
            for ce in row["cleanup_errors"]:
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-exec-attach-cp cleanup: {ce}")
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
                    f"{client_id} ({ver}) skew-exec-attach-cp status={row['status']} "
                    f"(pass={row['pass']}/{len(expected_pass_ids)}, "
                    f"skip={row['skip']}/{len(expected_skip_ids)}, fail={row['fail']})"
                )
        failed += step_failures

    expected_clients = {f"kubectl-{s}" for s in slots}
    if seen_clients != expected_clients:
        failed += 1
        failures.append(
            f"skew-exec-attach-cp client set mismatch: expected={sorted(expected_clients)} got={sorted(seen_clients)}"
        )

    if summary["overall"] != "PASS" and failed == 0:
        failed += 1
        failures.append(f"skew-exec-attach-cp overall status={summary['overall']}")

    return passed, failed, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RustKube Phase-1 test-kubectl-exec-attach-cp gate")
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
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-exec-attach-cp-") as td:
                workdir = Path(td)
                with HarnessServer(Path(args.harness_bin), workdir, guard=guard) as server:
                    print(
                        f"==> [test-kubectl-exec-attach-cp] live rk-apiserver "
                        f"(RBAC + admission + mTLS node_proxy + exec/attach) "
                        f"ready at {server.url} -> ws-kubelet {server.kubelet_url} "
                        f"({server.node_name}), spdy-only-kubelet {server.spdy_kubelet_url} "
                        f"({server.spdy_node_name})",
                        flush=True,
                    )
                    for slot in slots:
                        ver, kbin = bins[slot]
                        print(
                            f"==> [test-kubectl-exec-attach-cp] testing kubectl {slot} ({ver})",
                            flush=True,
                        )
                        runner = Runner(server, slot, ver, kbin, workdir)
                        runner.run_all()
                        total_pass += runner.passed
                        total_fail += runner.failed
                        all_failures.extend(runner.failures)

                    skew_pass, skew_fail, skew_failures = run_registered_exec_attach_cp_group(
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
                f"test-kubectl-exec-attach-cp: interrupted by {signal.Signals(exc.signum).name}; "
                "harness process group cleaned up",
                file=sys.stderr,
                flush=True,
            )
            return exc.exit_code

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}" for s in slots)
    print(
        f"==> [test-kubectl-exec-attach-cp] summary: {total_pass} passed, {total_fail} failed ({elapsed}s) "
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
