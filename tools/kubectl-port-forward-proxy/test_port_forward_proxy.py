#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-port-forward-proxy`: live unmodified `kubectl`
(v1.36 / v1.37 / v1.38 skew matrix) port-forward and proxy verification against
live HTTPS `rk-apiserver` proxying over verified mTLS to live
`rk-kubelet-streaming` (`--pod-backend-port` / `node_proxy`).

Executes BOTH:
  1. Targeted exit-criteria E2E tests across every selected pinned `kubectl`
     slot (`1.36`, `1.37`, `1.38`):
     - WebSocket (`KUBECTL_PORT_FORWARD_WEBSOCKETS=true`/default) AND forced
       SPDY (`KUBECTL_PORT_FORWARD_WEBSOCKETS=false`) port-forward to Pod,
       verifying via `/requests` that `Upgrade: websocket` AND `Upgrade: SPDY/3.1`
       were actually exercised (noting kubectl 1.38 locked WebSockets on), with
       16 concurrent multi-KiB payload streams verified end-to-end with zero
       cross-talk, corruption, or dropped streams.
     - Multi-port forwarding (`:8080 :8081 :8089` on a single session) hitting
       two distinct live pod HTTP backends concurrently, plus clean error on
       closed/unserved pod port `8089` without killing active streams on
       `8080`/`8081`.
     - Port-forward to `service/<svc>` (`port: 80 -> targetPort: 8080` and named
       `port: 81 -> targetPort: "pf-alt"`) and `deployment/<dep>` (`:8080`).
     - `kubectl proxy --port=0`: `/version`, API ConfigMap retrieval, default
       rejection of `/pods/<pod>/exec`, `pods/proxy` and `services/proxy`
       (numeric, named, and single-port default) returning exact status,
       headers, and body while stripping caller auth/impersonation/front-proxy
       headers and backend CORS policy headers and rewriting `Location`
       redirects cleanly, plus direct `kubectl get --raw .../proxy/...`.
     - Error paths (missing pod 404, Pending pod `--pod-running-timeout=2s`)
       and RBAC enforcement (`pods/portforward` `get`+`create` WebSocket
       upgrade check: 403 -> 403 -> 101; `pods/proxy` + `services/proxy`:
       403 -> 200).
  2. The repository's registered `GROUPS["port-forward-proxy"]` capability group
     (`--profile apiserver`) verbatim across every selected slot, verifying
     transcript presence, 0 unexpected skips, and an independent pinned 33-step
     expected step-ID set (10 `API` + 23 `NODES`) cross-checked against both
     `GROUPS["port-forward-proxy"].build()` and the pinned `control-plane` and
     `full-cluster` golden transcripts.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import datetime
import hashlib
import http.client
import http.server
import itertools
import json
import os
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
GOLDEN_CONTROL_PLANE_DIR = (
    SKEW_DIR / "golden" / "kube-apiserver-v1.37.3" / "control-plane" / "port-forward-proxy"
)
GOLDEN_FULL_CLUSTER_DIR = (
    SKEW_DIR / "golden" / "k3s-v1.37.3" / "full-cluster" / "port-forward-proxy"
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
CONCURRENT_STREAMS = 16
WS_PF_PROTOCOLS = (
    "v4.channel.k8s.io",
    "v5.channel.k8s.io",
    "SPDY/3.1+portforward.k8s.io",
)
FWD_LINE_RE = re.compile(r"Forwarding from 127\.0\.0\.1:(\d+) -> (\d+)")
PROXY_LINE_RE = re.compile(r"Starting to serve on 127\.0\.0\.1:(\d+)")

# Independently pinned step IDs from `GROUPS["port-forward-proxy"]` (33 total:
# 10 API-profile, 23 NODES-profile) cross-checked against BOTH
# `GROUPS["port-forward-proxy"].build()` and the pinned golden transcripts.
EXPECTED_PF_PROXY_APISERVER_STEP_IDS = frozenset(
    {
        "mk-cm",
        "proxy",
        "proxy-ready",
        "proxy-get-cm",
        "proxy-get-version",
        "proxy-reject-exec",
        "proxy-stop",
        "mk-pending",
        "port-forward-pending",
        "port-forward-not-found",
    }
)
EXPECTED_PF_PROXY_NODES_STEP_IDS = frozenset(
    {
        "mk-deploy",
        "mk-svc",
        "pf-rollout",
        "pf-pod",
        "pf-pod-ws",
        "pf-pod-ws-ready",
        "pf-pod-ws-get",
        "pf-pod-ws-stop",
        "pf-pod-spdy",
        "pf-pod-spdy-ready",
        "pf-pod-spdy-get",
        "pf-pod-spdy-stop",
        "pf-svc",
        "pf-svc-ready",
        "pf-svc-get",
        "pf-svc-stop",
        "pf-deploy",
        "pf-deploy-ready",
        "pf-deploy-get",
        "pf-deploy-stop",
        "services-proxy",
        "pods-proxy",
        "raw-services-proxy",
    }
)
# In kubectl >= 1.38, KUBECTL_PORT_FORWARD_WEBSOCKETS=false is ignored and the
# 4 forced-SPDY steps are skipped in the full-cluster golden.
EXPECTED_PF_PROXY_MINOR_38_SPDY_SKIPS = frozenset(
    {
        "pf-pod-spdy",
        "pf-pod-spdy-ready",
        "pf-pod-spdy-get",
        "pf-pod-spdy-stop",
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


def _slot_minor(slot: str) -> int:
    parts = slot.split(".")
    expect(len(parts) >= 2 and parts[1].isdigit(), f"unexpected kubectl slot {slot!r}")
    return int(parts[1])


def _detect_pod_ipv4() -> str:
    """Return a non-loopback local IPv4 address suitable for Pod.status.podIP
    and EndpointSlice.endpoints[].addresses (upstream EndpointSlice validation
    rejects 127.0.0.0/8 loopback addresses)."""
    for target in (("192.0.2.1", 80), ("8.8.8.8", 80), ("10.255.255.254", 80)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(target)
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127.") and ip != "0.0.0.0":
                    return ip
        except OSError:
            continue
    raise RuntimeError(
        "could not determine a non-loopback local IPv4 address for EndpointSlice / Pod podIP"
    )


class _QuietThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


class PodBackendServer:
    """Multi-threaded HTTP backend simulating a live pod container HTTP server
    for both `kubectl port-forward` (via 127.0.0.1) and `pods|services/proxy`
    (via the host's non-loopback `pod_ip`)."""

    def __init__(self, backend_id: str, pod_ip: str) -> None:
        self.backend_id = backend_id
        self.pod_ip = pod_ip
        self._server: _QuietThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0
        self._conn_lock = threading.Lock()
        self._conn_ids = itertools.count(1)
        self._rendezvous_lock = threading.Lock()
        self._rendezvous_groups: dict[str, dict[str, object]] = {}

    def _next_conn_id(self) -> int:
        with self._conn_lock:
            return next(self._conn_ids)

    def _wait_rendezvous(
        self, burst_id: str, seq: str, expected: int, timeout: float = 10.0
    ) -> tuple[bool, int]:
        with self._rendezvous_lock:
            group = self._rendezvous_groups.get(burst_id)
            if group is None:
                group = {
                    "cond": threading.Condition(self._rendezvous_lock),
                    "arrived": set(),
                    "aborted": False,
                }
                self._rendezvous_groups[burst_id] = group
            arrived: set[str] = group["arrived"]  # type: ignore[assignment]
            cond: threading.Condition = group["cond"]  # type: ignore[assignment]
            arrived.add(seq)
            if len(arrived) >= expected:
                cond.notify_all()
            else:
                deadline = time.monotonic() + timeout
                while len(arrived) < expected and not group["aborted"]:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        group["aborted"] = True
                        cond.notify_all()
                        break
                    cond.wait(timeout=remaining)
            reached = len(arrived) >= expected and not bool(group["aborted"])
            return reached, len(arrived)

    def _make_handler(self):
        backend_id = self.backend_id
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self) -> None:
                super().setup()
                self._conn_id = outer._next_conn_id()
                self._conn_seq = 0

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def _send_bytes(
                self,
                status: int,
                body: bytes,
                *,
                content_type: str = "text/plain; charset=utf-8",
                extra_headers: dict[str, str] | None = None,
                keep_alive: bool = False,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Backend-Id", backend_id)
                self.send_header("Connection", "keep-alive" if keep_alive else "close")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                if body:
                    self.wfile.write(body)
                self.close_connection = not keep_alive

            def _handle_all(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                body = self.rfile.read(length) if length > 0 else b""
                u = urlsplit(self.path)
                if u.path == "/hostname":
                    self._send_bytes(200, backend_id.encode("utf-8"))
                    return
                if u.path == "/keepalive":
                    self._conn_seq += 1
                    payload = json.dumps(
                        {
                            "backend": backend_id,
                            "conn_id": self._conn_id,
                            "seq": self._conn_seq,
                            "query": u.query,
                        }
                    ).encode("utf-8")
                    self._send_bytes(
                        200,
                        payload,
                        content_type="application/json",
                        keep_alive=True,
                    )
                    return
                if u.path.startswith("/rendezvous/"):
                    parts = u.path.split("/")
                    if len(parts) != 4 or not parts[2] or not parts[3]:
                        self._send_bytes(400, b"invalid rendezvous path")
                        return
                    burst_id, seq = parts[2], parts[3]
                    qs = parse_qs(u.query)
                    try:
                        expected = int((qs.get("count") or ["1"])[0])
                    except ValueError:
                        self._send_bytes(400, b"invalid rendezvous count")
                        return
                    reached, arrived_count = outer._wait_rendezvous(burst_id, seq, expected)
                    if not reached:
                        err_payload = json.dumps(
                            {
                                "error": "rendezvous timeout",
                                "burst_id": burst_id,
                                "seq": seq,
                                "arrived": arrived_count,
                                "expected": expected,
                            }
                        ).encode("utf-8")
                        self._send_bytes(504, err_payload, content_type="application/json")
                        return
                    hdrs = {k.lower(): v for k, v in self.headers.items()}
                    payload = json.dumps(
                        {
                            "backend": backend_id,
                            "method": method,
                            "path": u.path,
                            "query": u.query,
                            "burst_id": burst_id,
                            "seq": seq,
                            "rendezvous_count": arrived_count,
                            "request_id": hdrs.get("x-req-id", ""),
                            "body_len": len(body),
                            "body_sha256": hashlib.sha256(body).hexdigest(),
                        }
                    ).encode("utf-8")
                    self._send_bytes(200, payload, content_type="application/json")
                    return
                if u.path == "/":
                    self._send_bytes(200, f"root-{backend_id}".encode("utf-8"))
                    return
                if u.path == "/status/201":
                    self._send_bytes(
                        201,
                        b"created-body",
                        extra_headers={"X-Custom-Status": "created-ok"},
                    )
                    return
                if u.path == "/redirect-rel":
                    self._send_bytes(
                        302,
                        b"moved-rel",
                        extra_headers={"Location": "/after-rel?from=backend"},
                    )
                    return
                if u.path == "/redirect-abs":
                    self._send_bytes(
                        302,
                        b"moved-abs",
                        extra_headers={
                            "Location": f"http://{outer.pod_ip}:{outer.port}/after-abs?from=origin"
                        },
                    )
                    return
                if u.path == "/redirect-ext":
                    self._send_bytes(
                        302,
                        b"moved-ext",
                        extra_headers={"Location": "https://example.invalid/outside"},
                    )
                    return
                if u.path == "/echo":
                    hdrs = {k.lower(): v for k, v in self.headers.items()}
                    payload = json.dumps(
                        {
                            "backend": backend_id,
                            "method": method,
                            "path": u.path,
                            "query": u.query,
                            "request_id": hdrs.get("x-req-id", ""),
                            "headers": hdrs,
                            "body_len": len(body),
                            "body_sha256": hashlib.sha256(body).hexdigest(),
                        }
                    ).encode("utf-8")
                    self._send_bytes(
                        200,
                        payload,
                        content_type="application/json",
                        extra_headers={
                            "Access-Control-Allow-Origin": "*",
                            "Access-Control-Allow-Credentials": "true",
                            "Access-Control-Allow-Methods": "GET, POST, DELETE",
                            "Access-Control-Allow-Headers": "Authorization, X-Custom",
                            "Access-Control-Max-Age": "600",
                        },
                    )
                    return
                self._send_bytes(404, f"not found: {u.path}".encode("utf-8"))

            def do_GET(self) -> None:  # noqa: N802
                self._handle_all("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle_all("POST")

            def do_HEAD(self) -> None:  # noqa: N802
                self._handle_all("HEAD")

        return Handler

    def __enter__(self) -> PodBackendServer:
        srv = _QuietThreadingHTTPServer(("0.0.0.0", 0), self._make_handler())
        self._server = srv
        self.port = int(srv.server_address[1])
        t = threading.Thread(
            target=srv.serve_forever,
            kwargs={"poll_interval": 0.05},
            name=f"pod-backend-{self.backend_id}",
            daemon=True,
        )
        self._thread = t
        t.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        srv = self._server
        t = self._thread
        self._server = None
        self._thread = None
        if srv is not None:
            try:
                srv.shutdown()
            finally:
                srv.server_close()
        if t is not None:
            t.join(timeout=5)


class HarnessServer:
    """Manages a live `rk-apiserver` (`client_go_harness`) subprocess with
    real mTLS authn, RBAC authz, built-in admission, and a live mTLS
    `rk-kubelet-streaming` port-forward backend wired through `node_proxy`."""

    def __init__(
        self,
        binary: Path,
        workdir: Path,
        guard: SignalGuard,
        *,
        pod_backend_ports: dict[int, int],
        node_name: str = "worker-1",
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT_S,
    ) -> None:
        self.binary = binary
        self.workdir = workdir
        self.guard = guard
        self.pod_backend_ports = dict(pod_backend_ports)
        self.node_name = node_name
        self.startup_timeout = startup_timeout
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.readonly_kubeconfig = workdir / "reader.kubeconfig"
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
        cmd = [
            str(self.binary),
            "--kubeconfig",
            str(self.kubeconfig),
            "--readonly-kubeconfig",
            str(self.readonly_kubeconfig),
            "--enable-rbac",
            "--enable-admission",
            "--enable-node-proxy",
            "--kubelet-node-name",
            self.node_name,
        ]
        for pod_port, host_port in sorted(self.pod_backend_ports.items()):
            cmd.extend(["--pod-backend-port", f"{pod_port}={host_port}"])
        try:
            with self.guard.deferred():
                proc = subprocess.Popen(
                    cmd,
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

    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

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


def _http_call(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        hdrs.setdefault("Connection", "close")
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, raw
    finally:
        conn.close()


def _parse_forward_ports(stdout_text: str) -> dict[int, int]:
    """Return `{pod_port: local_port}` parsed from `kubectl port-forward` stdout."""
    out: dict[int, int] = {}
    for m in FWD_LINE_RE.finditer(stdout_text):
        local_p = int(m.group(1))
        pod_p = int(m.group(2))
        out[pod_p] = local_p
    return out


class Runner:
    """Executes targeted `kubectl port-forward` and `kubectl proxy` E2E tests
    against live HTTPS `rk-apiserver` -> mTLS `rk-kubelet-streaming` for one
    pinned kubectl slot."""

    def __init__(
        self,
        server: HarnessServer,
        slot: str,
        version: str,
        kubectl: Path,
        workdir: Path,
        pod_ip: str,
        backend_a_port: int,
        backend_b_port: int,
    ) -> None:
        self.server = server
        self.slot = slot
        self.minor = _slot_minor(slot)
        self.version = version
        self.kubectl = kubectl
        self.slug = slot.replace(".", "-")
        self.ns = f"pfproxy-{self.slug}"
        self.pod_ip = pod_ip
        self.backend_a_port = backend_a_port
        self.backend_b_port = backend_b_port
        self.workdir = workdir / f"kubectl-{slot}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.shared_cache = self.workdir / "disco-cache"
        self.shared_cache.mkdir(parents=True, exist_ok=True)
        self.observed_upgrades: set[str] = set()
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

    def start_bg_kubectl(
        self,
        name: str,
        *args: str,
        kubeconfig: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> BgKubectl:
        kc = kubeconfig or self.server.kubeconfig
        cmd = [
            str(self.kubectl),
            f"--kubeconfig={kc}",
            f"--cache-dir={self.shared_cache}",
            *args,
        ]
        out_file = self.workdir / f"bg-{name}.out"
        err_file = self.workdir / f"bg-{name}.err"
        return BgKubectl(
            cmd,
            self._env(kubeconfig=kc, extra_env=extra_env),
            self.workdir,
            out_file,
            err_file,
        )

    def _expect_request(
        self,
        reqs: list[dict],
        path_exact: str,
        *,
        statuses: tuple[int, ...],
        method: str | None = None,
        upgrade_lower: str | None = None,
        request_upgrade_lower: str | None = None,
        response_upgrade_lower: str | None = None,
        protocol: str | None = None,
        protocols: tuple[str, ...] | None = None,
        context: str = "",
    ) -> dict:
        want_req_upg = request_upgrade_lower if request_upgrade_lower is not None else upgrade_lower
        want_resp_upg = response_upgrade_lower if response_upgrade_lower is not None else upgrade_lower
        want_protos = protocols if protocols is not None else ((protocol,) if protocol is not None else None)
        matches: list[dict] = []
        for q in reqs:
            target = str(q.get("target") or "")
            if urlsplit(target).path != path_exact:
                continue
            if method is not None and str(q.get("method") or "").upper() != method.upper():
                continue
            if q.get("status") not in statuses:
                continue
            req_upg = str(q.get("request_upgrade") or "").lower()
            resp_upg = str(q.get("response_upgrade") or "").lower()
            proto = str(q.get("upgrade_protocol") or "")
            if want_req_upg is not None and req_upg != want_req_upg:
                continue
            if want_resp_upg is not None and resp_upg != want_resp_upg:
                continue
            if want_protos is not None and proto not in want_protos:
                continue
            matches.append(q)
        prefix = f"{context}: " if context else ""
        expect(
            bool(matches),
            f"{prefix}expected request method={method!r} path={path_exact!r} statuses={statuses} "
            f"req_upgrade={want_req_upg!r} resp_upgrade={want_resp_upg!r} "
            f"protocols={want_protos!r}; got={reqs}",
        )
        return matches[-1]

    @contextlib.contextmanager
    def _with_spdy_fallback_rbac(self):
        """Grant `rustkube-reader` read access to Pods/Services/Deployments and
        `create`-only access on `pods/portforward` (no `get`).

        Because `rk-apiserver` requires both `get` and `create` for WebSocket
        `GET /portforward` upgrades, `kubectl` (including v1.38+ which ignores
        `KUBECTL_PORT_FORWARD_WEBSOCKETS=false`) gets `403` on the WebSocket
        attempt and falls back to `POST /portforward` (`Upgrade: SPDY/3.1`),
        which succeeds with `create`-only authorization.
        """
        role_name = "pf-spdy-fallback-role"
        binding_name = "pf-spdy-fallback-binding"
        manifest = {
            "apiVersion": "v1",
            "kind": "List",
            "items": [
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "Role",
                    "metadata": {"name": role_name},
                    "rules": [
                        {
                            "apiGroups": [""],
                            "resources": ["pods", "services", "endpoints"],
                            "verbs": ["get", "list", "watch"],
                        },
                        {
                            "apiGroups": ["apps"],
                            "resources": ["deployments", "replicasets"],
                            "verbs": ["get", "list", "watch"],
                        },
                        {
                            "apiGroups": ["discovery.k8s.io"],
                            "resources": ["endpointslices"],
                            "verbs": ["get", "list", "watch"],
                        },
                        {
                            "apiGroups": [""],
                            "resources": ["pods/portforward"],
                            "verbs": ["create"],
                        },
                    ],
                },
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "RoleBinding",
                    "metadata": {"name": binding_name},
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
                        "name": role_name,
                    },
                },
            ],
        }
        r_create = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=manifest)
        expect(r_create.returncode == 0, f"create SPDY fallback RBAC: {r_create.stderr}")
        self.server.sync_rbac()
        try:
            yield
        finally:
            self.run_kubectl(
                "delete", "rolebinding", binding_name, "-n", self.ns, "--ignore-not-found=true"
            )
            self.run_kubectl(
                "delete", "role", role_name, "-n", self.ns, "--ignore-not-found=true"
            )
            self.server.sync_rbac()

    @contextlib.contextmanager
    def _port_forward_transport(self, mode: str):
        """Yield `(kubeconfig, extra_env)` that exercises genuine WebSocket (`mode='ws'`)
        or genuine SPDY/3.1 (`mode='spdy'`) on every pinned kubectl version."""
        if mode == "ws":
            yield None, {"KUBECTL_PORT_FORWARD_WEBSOCKETS": "true"}
            return
        expect(mode == "spdy", f"unsupported port-forward mode {mode!r}")
        if self.minor <= 37:
            yield None, {"KUBECTL_PORT_FORWARD_WEBSOCKETS": "false"}
            return
        # kubectl >= 1.38 ignores KUBECTL_PORT_FORWARD_WEBSOCKETS=false; force
        # genuine SPDY/3.1 fallback via create-only `pods/portforward` RBAC.
        with self._with_spdy_fallback_rbac():
            yield self.server.readonly_kubeconfig, {"KUBECTL_PORT_FORWARD_WEBSOCKETS": "true"}

    def _assert_pf_upgrade(
        self,
        reqs: list[dict],
        pf_path: str,
        mode: str,
        context: str,
    ) -> dict:
        if mode == "ws":
            rec = self._expect_request(
                reqs,
                pf_path,
                method="GET",
                statuses=(101,),
                upgrade_lower="websocket",
                protocols=WS_PF_PROTOCOLS,
                context=context,
            )
            self.observed_upgrades.add("websocket")
            return rec
        expect(mode == "spdy", f"unsupported port-forward mode {mode!r}")
        if self.minor >= 38:
            # Verify kubectl >= 1.38 attempted WebSocket GET (403) before falling back to SPDY/3.1.
            self._expect_request(
                reqs,
                pf_path,
                method="GET",
                statuses=(403,),
                request_upgrade_lower="websocket",
                context=f"{context} (v1.38+ WS GET 403 before SPDY fallback)",
            )
        rec = self._expect_request(
            reqs,
            pf_path,
            method="POST",
            statuses=(101,),
            upgrade_lower="spdy/3.1",
            protocol="portforward.k8s.io",
            context=context,
        )
        self.observed_upgrades.add("spdy/3.1")
        return rec

    def _run_concurrent_echo_burst(
        self,
        local_port: int,
        *,
        expected_backend: str,
        tag: str,
        count: int = CONCURRENT_STREAMS,
    ) -> None:
        """Open `count` truly concurrent HTTP POST streams over `local_port`
        hitting `/rendezvous/<tag>/<idx>?count=<count>` (which holds ALL `count`
        responses inside the pod backend until all `count` distinct requests have
        arrived simultaneously), asserting zero cross-talk, zero corruption, and
        zero dropped streams."""
        items: list[tuple[int, str, bytes, str]] = []
        for i in range(count):
            req_id = f"{tag}-{i:02d}"
            # Deterministic multi-KiB payload unique to each concurrent stream.
            seed = f"rk-pf-{req_id}-".encode("ascii")
            size = 16 * 1024 + i * 1024
            payload = (seed * ((size // len(seed)) + 1))[:size]
            digest = hashlib.sha256(payload).hexdigest()
            items.append((i, req_id, payload, digest))

        def worker(item: tuple[int, str, bytes, str]) -> tuple[int, str]:
            idx, req_id, payload, want_sha = item
            status, hdrs, raw = _http_call(
                local_port,
                "POST",
                f"/rendezvous/{tag}/{idx}?count={count}",
                headers={"X-Req-Id": req_id, "Content-Type": "application/octet-stream"},
                body=payload,
                timeout=20.0,
            )
            expect(status == 200, f"{req_id}: expected HTTP 200, got {status} body={raw[:200]!r}")
            expect(
                hdrs.get("x-backend-id") == expected_backend,
                f"{req_id}: expected X-Backend-Id={expected_backend!r}, got {hdrs.get('x-backend-id')!r}",
            )
            doc = json.loads(raw.decode("utf-8"))
            expect(doc.get("backend") == expected_backend, f"{req_id}: backend mismatch {doc!r}")
            expect(doc.get("method") == "POST", f"{req_id}: method mismatch {doc!r}")
            expect(doc.get("burst_id") == tag, f"{req_id}: burst_id mismatch {doc!r}")
            expect(doc.get("seq") == str(idx), f"{req_id}: seq cross-talk {doc!r}")
            expect(
                doc.get("rendezvous_count") == count,
                f"{req_id}: rendezvous concurrency count mismatch {doc.get('rendezvous_count')} != {count}",
            )
            expect(doc.get("request_id") == req_id, f"{req_id}: request_id cross-talk {doc!r}")
            expect(
                doc.get("body_len") == len(payload),
                f"{req_id}: body_len mismatch {doc.get('body_len')} != {len(payload)}",
            )
            expect(
                doc.get("body_sha256") == want_sha,
                f"{req_id}: sha256 corruption {doc.get('body_sha256')} != {want_sha}",
            )
            return idx, req_id

        with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
            futs = [pool.submit(worker, it) for it in items]
            results = [f.result(timeout=30.0) for f in futs]
        expect(len(results) == count, f"{tag}: expected {count} completed streams, got {len(results)}")

    def _setup_fixtures(self) -> None:
        r_ns = self.run_kubectl("create", "namespace", self.ns)
        expect(r_ns.returncode == 0, f"create namespace {self.ns}: {r_ns.stderr}")
        r_sa = self.run_kubectl("create", "serviceaccount", "default", "-n", self.ns)
        expect(r_sa.returncode == 0, f"create default SA in {self.ns}: {r_sa.stderr}")

        # Primary Running/Ready pod on worker-1 with loopback podIP for pods/proxy + services/proxy.
        pod_manifest = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "pf-pod",
                "labels": {"app": "pf-demo"},
            },
            "spec": {
                "nodeName": self.server.node_name,
                "restartPolicy": "Always",
                "containers": [
                    {
                        "name": "app",
                        "image": "registry.k8s.io/pause:3.10.1",
                        "ports": [
                            {"name": "http", "containerPort": self.backend_a_port, "protocol": "TCP"},
                            {"name": "pf-http", "containerPort": 8080, "protocol": "TCP"},
                            {"name": "pf-alt", "containerPort": 8081, "protocol": "TCP"},
                        ],
                    }
                ],
            },
        }
        r_pod = self.run_kubectl("create", "-n", self.ns, "-f", "-", "-o", "json", stdin=pod_manifest)
        expect(r_pod.returncode == 0, f"create pf-pod: {r_pod.stderr}")
        pod_doc = json.loads(r_pod.stdout)
        now_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        pod_doc["status"] = {
            "phase": "Running",
            "podIP": self.pod_ip,
            "podIPs": [{"ip": self.pod_ip}],
            "conditions": [{"type": "Ready", "status": "True"}],
            "containerStatuses": [
                {
                    "name": "app",
                    "ready": True,
                    "restartCount": 0,
                    "image": "registry.k8s.io/pause:3.10.1",
                    "state": {"running": {"startedAt": now_s}},
                }
            ],
        }
        r_st = self.run_kubectl(
            "replace", "--subresource=status", "-n", self.ns, "-f", "-", stdin=pod_doc
        )
        expect(r_st.returncode == 0, f"update pf-pod status: {r_st.stderr}")

        # Multi-port Service backed by pf-pod:
        # - port 80 (http) -> targetPort 8080 (kubectl port-forward) / EndpointSlice port backend_a_port (services/proxy)
        # - port 81 (alt)  -> targetPort "pf-alt" (named -> 8081) / EndpointSlice port backend_b_port (services/proxy)
        svc_manifest = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "pf-svc"},
            "spec": {
                "selector": {"app": "pf-demo"},
                "ports": [
                    {"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"},
                    {"name": "alt", "port": 81, "targetPort": "pf-alt", "protocol": "TCP"},
                ],
            },
        }
        r_svc = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=svc_manifest)
        expect(r_svc.returncode == 0, f"create pf-svc: {r_svc.stderr}")

        eps_manifest = {
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {
                "name": "pf-svc-ep1",
                "labels": {"kubernetes.io/service-name": "pf-svc"},
            },
            "addressType": "IPv4",
            "endpoints": [
                {
                    "addresses": [self.pod_ip],
                    "conditions": {"ready": True},
                    "targetRef": {"kind": "Pod", "namespace": self.ns, "name": "pf-pod"},
                }
            ],
            "ports": [
                {"name": "http", "port": self.backend_a_port, "protocol": "TCP"},
                {"name": "alt", "port": self.backend_b_port, "protocol": "TCP"},
            ],
        }
        r_eps = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=eps_manifest)
        expect(r_eps.returncode == 0, f"create pf-svc-ep1: {r_eps.stderr}")

        # Single-port named Service (`name: "web"`): upstream ResourceLocation
        # rejects omitted `:port` with 503 and accepts explicit `:web` with 200.
        svc_single = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "pf-svc-single"},
            "spec": {
                "selector": {"app": "pf-demo"},
                "ports": [{"name": "web", "port": 80, "targetPort": 8080, "protocol": "TCP"}],
            },
        }
        r_svcs = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=svc_single)
        expect(r_svcs.returncode == 0, f"create pf-svc-single: {r_svcs.stderr}")

        eps_single = {
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {
                "name": "pf-svc-single-ep1",
                "labels": {"kubernetes.io/service-name": "pf-svc-single"},
            },
            "addressType": "IPv4",
            "endpoints": [
                {
                    "addresses": [self.pod_ip],
                    "conditions": {"ready": True},
                    "targetRef": {"kind": "Pod", "namespace": self.ns, "name": "pf-pod"},
                }
            ],
            "ports": [{"name": "web", "port": self.backend_a_port, "protocol": "TCP"}],
        }
        r_epss = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=eps_single)
        expect(r_epss.returncode == 0, f"create pf-svc-single-ep1: {r_epss.stderr}")

        # Single-port unnamed Service (`name: ""`): omitted `:port` matches `""` → 200.
        svc_unnamed = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "pf-svc-unnamed"},
            "spec": {
                "selector": {"app": "pf-demo"},
                "ports": [{"port": 80, "targetPort": 8080, "protocol": "TCP"}],
            },
        }
        r_svcu = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=svc_unnamed)
        expect(r_svcu.returncode == 0, f"create pf-svc-unnamed: {r_svcu.stderr}")

        eps_unnamed = {
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {
                "name": "pf-svc-unnamed-ep1",
                "labels": {"kubernetes.io/service-name": "pf-svc-unnamed"},
            },
            "addressType": "IPv4",
            "endpoints": [
                {
                    "addresses": [self.pod_ip],
                    "conditions": {"ready": True},
                    "targetRef": {"kind": "Pod", "namespace": self.ns, "name": "pf-pod"},
                }
            ],
            "ports": [{"name": "", "port": self.backend_a_port, "protocol": "TCP"}],
        }
        r_epsu = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=eps_unnamed)
        expect(r_epsu.returncode == 0, f"create pf-svc-unnamed-ep1: {r_epsu.stderr}")

        # Deployment matching pf-pod via selector.
        dep_manifest = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "pf-deploy"},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "pf-demo"}},
                "template": {
                    "metadata": {"labels": {"app": "pf-demo"}},
                    "spec": {
                        "containers": [
                            {"name": "app", "image": "registry.k8s.io/pause:3.10.1"}
                        ]
                    },
                },
            },
        }
        r_dep = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=dep_manifest)
        expect(r_dep.returncode == 0, f"create pf-deploy: {r_dep.stderr}")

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

    def test_01_pod_port_forward_websocket_concurrent(self) -> str:
        self.server.clear_requests()
        with self._port_forward_transport("ws") as (kc, env_override):
            with self.start_bg_kubectl(
                "pf-pod-ws",
                "port-forward",
                "-n",
                self.ns,
                "pod/pf-pod",
                ":8080",
                kubeconfig=kc,
                extra_env=env_override,
            ) as bg:
                out = bg.wait_stdout(
                    lambda t: 8080 in _parse_forward_ports(t),
                    desc="WebSocket pod port-forward ready",
                )
                local_port = _parse_forward_ports(out)[8080]
                self._run_concurrent_echo_burst(
                    local_port,
                    expected_backend="backend-a",
                    tag=f"ws-{self.slug}",
                    count=CONCURRENT_STREAMS,
                )

        rec = self._assert_pf_upgrade(
            self.server.get_requests(),
            f"/api/v1/namespaces/{self.ns}/pods/pf-pod/portforward",
            "ws",
            "WebSocket pod port-forward",
        )
        return (
            f"Upgrade={rec['response_upgrade']} ({rec['upgrade_protocol']}) + "
            f"{CONCURRENT_STREAMS}-way rendezvous multi-KiB burst verified"
        )

    def test_02_pod_port_forward_spdy_concurrent(self) -> str:
        self.server.clear_requests()
        with self._port_forward_transport("spdy") as (kc, env_override):
            with self.start_bg_kubectl(
                "pf-pod-spdy",
                "port-forward",
                "-n",
                self.ns,
                "pod/pf-pod",
                ":8080",
                kubeconfig=kc,
                extra_env=env_override,
            ) as bg:
                out = bg.wait_stdout(
                    lambda t: 8080 in _parse_forward_ports(t),
                    desc="SPDY pod port-forward ready",
                )
                local_port = _parse_forward_ports(out)[8080]
                self._run_concurrent_echo_burst(
                    local_port,
                    expected_backend="backend-a",
                    tag=f"spdy-{self.slug}",
                    count=CONCURRENT_STREAMS,
                )

        rec = self._assert_pf_upgrade(
            self.server.get_requests(),
            f"/api/v1/namespaces/{self.ns}/pods/pf-pod/portforward",
            "spdy",
            "SPDY/3.1 pod port-forward",
        )
        via = "create-only RBAC fallback" if self.minor >= 38 else "env opt-out"
        return (
            f"Upgrade={rec['response_upgrade']} ({rec['upgrade_protocol']}, {via}) + "
            f"{CONCURRENT_STREAMS}-way rendezvous multi-KiB burst verified"
        )

    def test_03_multi_port_and_closed_port_isolation(self) -> str:
        # Exercise multi-port (:8080 -> backend-a, :8081 -> backend-b) on a SINGLE
        # `kubectl port-forward` session under BOTH WebSocket and genuine SPDY/3.1
        # on every kubectl version. Hold active HTTP/1.1 keep-alive connections
        # IN FLIGHT on BOTH :8080 and :8081 while dialing closed pod port :8089 on
        # the SAME pod:
        # - Upstream `client-go/tools/portforward/portforward.go:549` closes its
        #   own streamConn and exits with `rc=1` ("error: lost connection to pod")
        #   on any non-empty `errorStream` message, so we verify that standalone
        #   closed-port `:8089` exits cleanly with `0 < rc < 124` and reports
        #   connection refused on stderr (same-SPDY-session in-flight sibling
        #   isolation is verified directly in `rk-kubelet-streaming`).
        # - Meanwhile the ALREADY-OPEN in-flight keep-alive streams on :8080 and
        #   :8081 continue exchanging bytes on the exact same backend TCP
        #   connections (`conn_id`, `seq == 2`) completely untouched!
        pf_path = f"/api/v1/namespaces/{self.ns}/pods/pf-pod/portforward"
        modes = ("ws", "spdy")

        for mode_name in modes:
            self.server.clear_requests()
            with self._port_forward_transport(mode_name) as (kc, env_override):
                with self.start_bg_kubectl(
                    f"pf-multi-{mode_name}",
                    "port-forward",
                    "-n",
                    self.ns,
                    "pod/pf-pod",
                    ":8080",
                    ":8081",
                    kubeconfig=kc,
                    extra_env=env_override,
                ) as bg:
                    out = bg.wait_stdout(
                        lambda t: {8080, 8081}.issubset(_parse_forward_ports(t)),
                        desc=f"multi-port ({mode_name}) port-forward ready",
                    )
                    ports = _parse_forward_ports(out)

                    # 1. Hit 8080 and 8081 simultaneously with 8-way rendezvous bursts.
                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                        fa = pool.submit(
                            self._run_concurrent_echo_burst,
                            ports[8080],
                            expected_backend="backend-a",
                            tag=f"mp-{mode_name}-a-{self.slug}",
                            count=8,
                        )
                        fb = pool.submit(
                            self._run_concurrent_echo_burst,
                            ports[8081],
                            expected_backend="backend-b",
                            tag=f"mp-{mode_name}-b-{self.slug}",
                            count=8,
                        )
                        fa.result(timeout=30.0)
                        fb.result(timeout=30.0)

                    # 2. Hold active keep-alive connections IN FLIGHT on BOTH :8080 and :8081.
                    keep_a = http.client.HTTPConnection("127.0.0.1", ports[8080], timeout=15.0)
                    keep_b = http.client.HTTPConnection("127.0.0.1", ports[8081], timeout=15.0)
                    try:
                        keep_a.request(
                            "GET", "/keepalive?step=before", headers={"Connection": "keep-alive"}
                        )
                        resp_a1 = keep_a.getresponse()
                        raw_a1 = resp_a1.read()
                        expect(
                            resp_a1.status == 200,
                            f"multi-port ({mode_name}) 8080 keepalive before failed: "
                            f"{resp_a1.status} {raw_a1!r}",
                        )
                        doc_a1 = json.loads(raw_a1.decode("utf-8"))
                        expect(
                            doc_a1.get("backend") == "backend-a" and doc_a1.get("seq") == 1,
                            f"multi-port ({mode_name}) unexpected 8080 keepalive before: {doc_a1!r}",
                        )

                        keep_b.request(
                            "GET", "/keepalive?step=before", headers={"Connection": "keep-alive"}
                        )
                        resp_b1 = keep_b.getresponse()
                        raw_b1 = resp_b1.read()
                        expect(
                            resp_b1.status == 200,
                            f"multi-port ({mode_name}) 8081 keepalive before failed: "
                            f"{resp_b1.status} {raw_b1!r}",
                        )
                        doc_b1 = json.loads(raw_b1.decode("utf-8"))
                        expect(
                            doc_b1.get("backend") == "backend-b" and doc_b1.get("seq") == 1,
                            f"multi-port ({mode_name}) unexpected 8081 keepalive before: {doc_b1!r}",
                        )

                        # Verify the healthy multi-port tunnel's handshake independently
                        # BEFORE launching the standalone closed-port process on the same
                        # `/portforward` path, then clear `/requests` so the closed-port
                        # process's handshake is also verified independently.
                        self._assert_pf_upgrade(
                            self.server.get_requests(),
                            pf_path,
                            mode_name,
                            f"multi-port ({mode_name})",
                        )
                        self.server.clear_requests()

                        # 3. WHILE both :8080 and :8081 streams are actively open in flight,
                        #    dial closed pod port :8089 on the same pod and assert clean
                        #    diagnostic + clean non-zero exit (`0 < rc < 124`).
                        with self.start_bg_kubectl(
                            f"pf-closed-{mode_name}",
                            "port-forward",
                            "-n",
                            self.ns,
                            "pod/pf-pod",
                            ":8089",
                            kubeconfig=kc,
                            extra_env=env_override,
                        ) as bg_closed:
                            closed_out = bg_closed.wait_stdout(
                                lambda t: 8089 in _parse_forward_ports(t),
                                desc=f"closed-port ({mode_name}) port-forward ready",
                            )
                            closed_port = _parse_forward_ports(closed_out)[8089]
                            closed_failed = False
                            try:
                                with socket.create_connection(
                                    ("127.0.0.1", closed_port), timeout=5.0
                                ) as s:
                                    s.settimeout(5.0)
                                    s.sendall(
                                        b"GET /hostname HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                                    )
                                    data = s.recv(4096)
                                    if data == b"":
                                        closed_failed = True
                            except OSError:
                                closed_failed = True
                            expect(
                                closed_failed,
                                f"closed-port ({mode_name}): expected closed pod port 8089 to fail/EOF cleanly",
                            )
                            expect(
                                bg_closed.proc is not None,
                                f"closed-port ({mode_name}): missing kubectl subprocess handle",
                            )
                            closed_rc = bg_closed.proc.wait(timeout=10.0)
                            closed_stderr = bg_closed.stderr()
                            expect(
                                0 < closed_rc < 124,
                                f"closed-port ({mode_name}): expected clean failure (0 < rc < 124), "
                                f"got rc={closed_rc} stderr={closed_stderr!r}",
                            )
                            expect(
                                "8089" in closed_stderr
                                and "connection refused" in closed_stderr.lower(),
                                f"closed-port ({mode_name}): expected port 8089 connection refused on stderr, "
                                f"got stderr={closed_stderr!r}",
                            )

                        self._assert_pf_upgrade(
                            self.server.get_requests(),
                            pf_path,
                            mode_name,
                            f"closed-port ({mode_name})",
                        )

                        # 4. Exchange more bytes over BOTH ALREADY-OPEN in-flight streams
                        #    (exact same backend TCP `conn_id`, next `seq == 2`) to prove
                        #    active streams survive untouched!
                        expect(
                            bg.is_alive(),
                            f"multi-port ({mode_name}): active tunnel died during closed-port test; "
                            f"stderr={bg.stderr()!r}",
                        )
                        keep_a.request(
                            "GET", "/keepalive?step=after", headers={"Connection": "keep-alive"}
                        )
                        resp_a2 = keep_a.getresponse()
                        raw_a2 = resp_a2.read()
                        expect(
                            resp_a2.status == 200,
                            f"multi-port ({mode_name}) in-flight 8080 keepalive after :8089 failed: "
                            f"{resp_a2.status} {raw_a2!r}",
                        )
                        doc_a2 = json.loads(raw_a2.decode("utf-8"))
                        expect(
                            doc_a2.get("backend") == "backend-a"
                            and doc_a2.get("conn_id") == doc_a1["conn_id"]
                            and doc_a2.get("seq") == 2,
                            f"multi-port ({mode_name}) in-flight 8080 stream did not survive untouched: "
                            f"before={doc_a1!r} after={doc_a2!r}",
                        )

                        keep_b.request(
                            "GET", "/keepalive?step=after", headers={"Connection": "keep-alive"}
                        )
                        resp_b2 = keep_b.getresponse()
                        raw_b2 = resp_b2.read()
                        expect(
                            resp_b2.status == 200,
                            f"multi-port ({mode_name}) in-flight 8081 keepalive after :8089 failed: "
                            f"{resp_b2.status} {raw_b2!r}",
                        )
                        doc_b2 = json.loads(raw_b2.decode("utf-8"))
                        expect(
                            doc_b2.get("backend") == "backend-b"
                            and doc_b2.get("conn_id") == doc_b1["conn_id"]
                            and doc_b2.get("seq") == 2,
                            f"multi-port ({mode_name}) in-flight 8081 stream did not survive untouched: "
                            f"before={doc_b1!r} after={doc_b2!r}",
                        )
                    finally:
                        keep_a.close()
                        keep_b.close()

        return (
            "multi-port :8080/:8081 in-flight keep-alive across closed-port :8089 "
            "(clean rc=1 diagnostic) verified (ws+spdy)"
        )

    def test_04_port_forward_service_and_deployment(self) -> str:
        pf_path = f"/api/v1/namespaces/{self.ns}/pods/pf-pod/portforward"
        targets = (
            ("svc-80", "service/pf-svc", ":80", 8080, "backend-a"),
            ("svc-81", "service/pf-svc", ":81", 8081, "backend-b"),
            ("deploy", "deployment/pf-deploy", ":8080", 8080, "backend-a"),
        )
        for mode_name in ("ws", "spdy"):
            with self._port_forward_transport(mode_name) as (kc, env_override):
                for label, resource, port_spec, pod_port, expected_backend in targets:
                    self.server.clear_requests()
                    with self.start_bg_kubectl(
                        f"pf-{label}-{mode_name}",
                        "port-forward",
                        "-n",
                        self.ns,
                        resource,
                        port_spec,
                        kubeconfig=kc,
                        extra_env=env_override,
                    ) as bg:
                        out = bg.wait_stdout(
                            lambda t, pp=pod_port: pp in _parse_forward_ports(t),
                            desc=f"{resource} {port_spec} -> {pod_port} ({mode_name}) ready",
                        )
                        local_p = _parse_forward_ports(out)[pod_port]
                        self._run_concurrent_echo_burst(
                            local_p,
                            expected_backend=expected_backend,
                            tag=f"{label}-{mode_name}-{self.slug}",
                            count=8,
                        )
                    self._assert_pf_upgrade(
                        self.server.get_requests(),
                        pf_path,
                        mode_name,
                        f"{resource} {port_spec} ({mode_name})",
                    )

        return (
            "service/pf-svc (:80->8080, :81->named pf-alt->8081) + "
            "deployment/pf-deploy (:8080) verified over BOTH WebSocket and SPDY/3.1"
        )

    def test_05_kubectl_proxy_and_proxy_subresources(self) -> str:
        cm = {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "proxy-cm"},
            "data": {"via": "kubectl-proxy", "slot": self.slot},
        }
        r_cm = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=cm)
        expect(r_cm.returncode == 0, f"create proxy-cm: {r_cm.stderr}")

        with self.start_bg_kubectl("proxy", "proxy", "--port=0") as bg:
            out = bg.wait_stdout(
                lambda t: PROXY_LINE_RE.search(t) is not None,
                desc="kubectl proxy ready",
            )
            m = PROXY_LINE_RE.search(out)
            expect(m is not None, f"missing proxy port in {out!r}")
            assert_port = int(m.group(1))

            # 1. /version
            st, _, raw = _http_call(assert_port, "GET", "/version")
            expect(st == 200, f"proxy /version status={st} body={raw!r}")
            ver_doc = json.loads(raw.decode("utf-8"))
            expect(bool(ver_doc.get("gitVersion")), f"proxy /version missing gitVersion: {ver_doc!r}")

            # 2. ConfigMap via proxy
            st, _, raw = _http_call(
                assert_port, "GET", f"/api/v1/namespaces/{self.ns}/configmaps/proxy-cm"
            )
            expect(st == 200, f"proxy configmap status={st} body={raw!r}")
            cm_doc = json.loads(raw.decode("utf-8"))
            expect(
                cm_doc.get("data", {}).get("via") == "kubectl-proxy",
                f"proxy configmap data mismatch: {cm_doc!r}",
            )

            # 3. Default exec rejection (upstream proxy-reject-exec)
            st, _, raw = _http_call(
                assert_port, "GET", f"/api/v1/namespaces/{self.ns}/pods/pf-pod/exec"
            )
            expect(
                st == 403,
                f"kubectl proxy must reject pods/exec by default with 403, got {st} body={raw!r}",
            )

            # 4. pods/proxy: numeric port, header/credential/CORS hygiene, exact response
            pod_proxy_prefix = f"/api/v1/namespaces/{self.ns}/pods/pf-pod:{self.backend_a_port}/proxy"
            st, hdrs, raw = _http_call(
                assert_port,
                "GET",
                f"{pod_proxy_prefix}/echo?from=pod-proxy",
                headers={
                    "Authorization": "Bearer caller-secret-must-not-leak",
                    "Impersonate-User": "impersonated-admin",
                    "Impersonate-Group": "system:masters",
                    "X-Remote-User": "mallory",
                    "X-Remote-Group": "system:masters",
                    "X-Remote-Extra-Scopes": "all",
                    "X-App-Client": "preserved-header",
                },
            )
            expect(st == 200, f"pods/proxy GET /echo status={st} body={raw!r}")
            expect(hdrs.get("x-backend-id") == "backend-a", f"pods/proxy header mismatch: {hdrs!r}")
            expect(
                hdrs.get("access-control-max-age") == "600",
                f"pods/proxy dropped non-policy CORS header: {hdrs!r}",
            )
            for cors in (
                "access-control-allow-origin",
                "access-control-allow-credentials",
                "access-control-allow-methods",
                "access-control-allow-headers",
            ):
                expect(cors not in hdrs, f"pods/proxy leaked backend CORS header {cors!r}: {hdrs!r}")
            echo = json.loads(raw.decode("utf-8"))
            expect(echo["backend"] == "backend-a", f"pods/proxy backend mismatch: {echo!r}")
            expect(echo["path"] == "/echo" and echo["query"] == "from=pod-proxy", f"echo={echo!r}")
            rx_hdrs = echo["headers"]
            expect(
                rx_hdrs.get("x-app-client") == "preserved-header",
                f"pods/proxy dropped end-to-end header X-App-Client: {rx_hdrs!r}",
            )
            for leaked in (
                "authorization",
                "impersonate-user",
                "impersonate-group",
                "x-remote-user",
                "x-remote-group",
                "x-remote-extra-scopes",
            ):
                expect(
                    leaked not in rx_hdrs,
                    f"pods/proxy leaked sensitive caller header {leaked!r} to pod: {rx_hdrs!r}",
                )

            # 5a. pods/proxy with a NAMED port: upstream pod ResourceLocation
            # (pkg/registry/core/pod/strategy.go) copies the port string into
            # loc.Host unresolved, so `pf-pod:http` fails Go's url.Parse with
            # 503 `invalid port ":http" after host`. Only services/proxy
            # resolves named ports (step 7).
            st, _, raw = _http_call(
                assert_port,
                "GET",
                f"/api/v1/namespaces/{self.ns}/pods/pf-pod:http/proxy/echo?named=1",
            )
            expect(
                st == 503 and b'invalid port \\":http\\" after host' in raw,
                f"pods/proxy named port must fail like upstream (503 invalid port): status={st} body={raw!r}",
            )
            # 5b. pods/proxy: numeric container port + POST body
            post_body = (b"proxy-post-payload-" * 512)
            st, _, raw = _http_call(
                assert_port,
                "POST",
                f"{pod_proxy_prefix}/echo?named=1",
                body=post_body,
                headers={"Content-Type": "application/octet-stream"},
            )
            expect(st == 200, f"pods/proxy POST status={st} body={raw!r}")
            echo_post = json.loads(raw.decode("utf-8"))
            expect(
                echo_post["body_len"] == len(post_body)
                and echo_post["body_sha256"] == hashlib.sha256(post_body).hexdigest(),
                f"pods/proxy POST body mismatch: {echo_post!r}",
            )

            st, hdrs, raw = _http_call(assert_port, "GET", f"{pod_proxy_prefix}/status/201")
            expect(
                st == 201 and hdrs.get("x-custom-status") == "created-ok" and raw == b"created-body",
                f"pods/proxy custom 201 mismatch: st={st} hdrs={hdrs!r} raw={raw!r}",
            )

            # 6. pods/proxy: bare root 301 + Location redirect rewriting
            st, hdrs, _ = _http_call(assert_port, "GET", f"{pod_proxy_prefix}?q=1")
            expect(
                st == 301 and hdrs.get("location") == f"{pod_proxy_prefix}/?q=1",
                f"pods/proxy bare root 301 mismatch: st={st} loc={hdrs.get('location')!r}",
            )
            st, hdrs, _ = _http_call(assert_port, "GET", f"{pod_proxy_prefix}/redirect-rel")
            expect(
                st == 302 and hdrs.get("location") == f"{pod_proxy_prefix}/after-rel?from=backend",
                f"pods/proxy relative Location rewrite mismatch: st={st} loc={hdrs.get('location')!r}",
            )
            st, hdrs, _ = _http_call(assert_port, "GET", f"{pod_proxy_prefix}/redirect-abs")
            expect(
                st == 302 and hdrs.get("location") == f"{pod_proxy_prefix}/after-abs?from=origin",
                f"pods/proxy origin Location rewrite mismatch: st={st} loc={hdrs.get('location')!r}",
            )
            st, hdrs, _ = _http_call(assert_port, "GET", f"{pod_proxy_prefix}/redirect-ext")
            expect(
                st == 302 and hdrs.get("location") == "https://example.invalid/outside",
                f"pods/proxy external Location must stay untouched: st={st} loc={hdrs.get('location')!r}",
            )

            # 7. services/proxy: numeric port (:80), named port (:alt), single-port default, + redirect rewrite
            svc_prefix = f"/api/v1/namespaces/{self.ns}/services/pf-svc:80/proxy"
            st, hdrs, raw = _http_call(assert_port, "GET", f"{svc_prefix}/echo?from=svc-num")
            expect(st == 200, f"services/proxy :80 status={st} body={raw!r}")
            expect("access-control-allow-origin" not in hdrs, f"services/proxy leaked CORS: {hdrs!r}")
            expect(json.loads(raw.decode("utf-8"))["backend"] == "backend-a", f"services/proxy :80={raw!r}")

            st, _, raw = _http_call(
                assert_port,
                "GET",
                f"/api/v1/namespaces/{self.ns}/services/pf-svc:alt/proxy/echo?from=svc-named",
            )
            expect(st == 200, f"services/proxy :alt status={st} body={raw!r}")
            expect(json.loads(raw.decode("utf-8"))["backend"] == "backend-b", f"services/proxy :alt={raw!r}")

            # Upstream ResourceLocation semantics:
            # - Omitted `:port` on a single-port NAMED Service (`name: "web"`) -> 503
            st, _, raw = _http_call(
                assert_port,
                "GET",
                f"/api/v1/namespaces/{self.ns}/services/pf-svc-single/proxy/echo?from=svc-named-omitted",
            )
            expect(
                st == 503,
                f"services/proxy omitted port on single-port named Service must return 503, "
                f"got {st} body={raw!r}",
            )

            # - Explicit `:web` on the single-port NAMED Service -> 200
            st, _, raw = _http_call(
                assert_port,
                "GET",
                f"/api/v1/namespaces/{self.ns}/services/pf-svc-single:web/proxy/echo?from=svc-named-explicit",
            )
            expect(st == 200, f"services/proxy :web status={st} body={raw!r}")
            expect(
                json.loads(raw.decode("utf-8"))["backend"] == "backend-a",
                f"services/proxy :web={raw!r}",
            )

            # - Omitted `:port` on a single-port UNNAMED Service (`name: ""`) -> 200
            st, _, raw = _http_call(
                assert_port,
                "GET",
                f"/api/v1/namespaces/{self.ns}/services/pf-svc-unnamed/proxy/echo?from=svc-unnamed-default",
            )
            expect(st == 200, f"services/proxy single-port unnamed status={st} body={raw!r}")
            expect(
                json.loads(raw.decode("utf-8"))["backend"] == "backend-a",
                f"services/proxy single-port unnamed={raw!r}",
            )

            st, hdrs, _ = _http_call(assert_port, "GET", f"{svc_prefix}/redirect-rel")
            expect(
                st == 302 and hdrs.get("location") == f"{svc_prefix}/after-rel?from=backend",
                f"services/proxy Location rewrite mismatch: st={st} loc={hdrs.get('location')!r}",
            )

        # 8. Direct `kubectl get --raw` for both pods/proxy and services/proxy.
        r_raw_pod = self.run_kubectl(
            "get",
            "--raw",
            f"/api/v1/namespaces/{self.ns}/pods/pf-pod:{self.backend_a_port}/proxy/hostname",
        )
        expect(
            r_raw_pod.returncode == 0 and r_raw_pod.stdout.strip() == "backend-a",
            f"kubectl get --raw pods/proxy failed: rc={r_raw_pod.returncode} "
            f"out={r_raw_pod.stdout!r} err={r_raw_pod.stderr!r}",
        )
        r_raw_svc = self.run_kubectl(
            "get",
            "--raw",
            f"/api/v1/namespaces/{self.ns}/services/pf-svc:80/proxy/hostname",
        )
        expect(
            r_raw_svc.returncode == 0 and r_raw_svc.stdout.strip() == "backend-a",
            f"kubectl get --raw services/proxy :80 failed: rc={r_raw_svc.returncode} "
            f"out={r_raw_svc.stdout!r} err={r_raw_svc.stderr!r}",
        )
        r_raw_svc_b = self.run_kubectl(
            "get",
            "--raw",
            f"/api/v1/namespaces/{self.ns}/services/pf-svc:alt/proxy/hostname",
        )
        expect(
            r_raw_svc_b.returncode == 0 and r_raw_svc_b.stdout.strip() == "backend-b",
            f"kubectl get --raw services/proxy :alt failed: rc={r_raw_svc_b.returncode} "
            f"out={r_raw_svc_b.stdout!r} err={r_raw_svc_b.stderr!r}",
        )
        return (
            "kubectl proxy (/version, configmap, exec 403, pods/proxy + services/proxy "
            "header/CORS hygiene & Location rewrite) + get --raw OK"
        )

    def test_06_error_paths_and_rbac(self) -> str:
        # 1. Missing pod 404
        self.server.clear_requests()
        r_missing = self.run_kubectl("port-forward", "-n", self.ns, "pod/does-not-exist", ":8080")
        expect_fail(r_missing, "port-forward missing pod")
        expect(
            'pods "does-not-exist" not found' in r_missing.stderr,
            f"missing pod stderr mismatch: {r_missing.stderr!r}",
        )
        self._expect_request(
            self.server.get_requests(),
            f"/api/v1/namespaces/{self.ns}/pods/does-not-exist",
            statuses=(404,),
            context="missing pod 404",
        )

        # 2. Pending/unscheduled pod fails cleanly on --pod-running-timeout=2s
        pending_manifest = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "pf-pending-local"},
            "spec": {
                "containers": [{"name": "app", "image": "registry.k8s.io/pause:3.10.1"}]
            },
        }
        r_cp = self.run_kubectl("create", "-n", self.ns, "-f", "-", "-o", "json", stdin=pending_manifest)
        expect(r_cp.returncode == 0, f"create pf-pending-local: {r_cp.stderr}")
        p_doc = json.loads(r_cp.stdout)
        p_doc["status"] = {"phase": "Pending"}
        r_ps = self.run_kubectl(
            "replace", "--subresource=status", "-n", self.ns, "-f", "-", stdin=p_doc
        )
        expect(r_ps.returncode == 0, f"set pf-pending-local Pending: {r_ps.stderr}")

        r_pend = self.run_kubectl(
            "port-forward",
            "-n",
            self.ns,
            "pod/pf-pending-local",
            ":8080",
            "--pod-running-timeout=2s",
            timeout=20,
        )
        expect_fail(r_pend, "port-forward pending pod")
        expect(
            "not running" in r_pend.stderr.lower() or "pending" in r_pend.stderr.lower(),
            f"pending pod stderr mismatch: {r_pend.stderr!r}",
        )

        # 3. RBAC: rustkube-reader has pods get/list/watch only -> pods/portforward 403
        ro_kc = self.server.readonly_kubeconfig
        rbac_pods_only = {
            "apiVersion": "v1",
            "kind": "List",
            "items": [
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "Role",
                    "metadata": {"name": "pf-rbac-role"},
                    "rules": [
                        {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]}
                    ],
                },
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "RoleBinding",
                    "metadata": {"name": "pf-rbac-binding"},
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
                        "name": "pf-rbac-role",
                    },
                },
            ],
        }
        r_rbac = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=rbac_pods_only)
        expect(r_rbac.returncode == 0, f"create initial RBAC: {r_rbac.stderr}")
        self.server.sync_rbac()

        pf_path = f"/api/v1/namespaces/{self.ns}/pods/pf-pod/portforward"
        self.server.clear_requests()
        r_pf_deny = self.run_kubectl(
            "port-forward",
            "-n",
            self.ns,
            "pod/pf-pod",
            ":8080",
            kubeconfig=ro_kc,
            extra_env={"KUBECTL_PORT_FORWARD_WEBSOCKETS": "true"},
            timeout=15,
        )
        expect_fail(r_pf_deny, "RBAC pods/portforward denied (no subresource grant)")
        expect(
            "forbidden" in r_pf_deny.stderr.lower() or "403" in r_pf_deny.stderr,
            f"expected 403/Forbidden on pods/portforward without grant, got: {r_pf_deny.stderr!r}",
        )
        self._expect_request(
            self.server.get_requests(),
            pf_path,
            method="GET",
            statuses=(403,),
            request_upgrade_lower="websocket",
            context="RBAC pods/portforward 403 (no grant, WS GET)",
        )

        # 4. Grant ONLY `get` on pods/portforward (no `create`): WebSocket GET upgrade MUST be 403!
        role_get_only = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "pf-rbac-role"},
            "rules": [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]},
                {"apiGroups": [""], "resources": ["pods/portforward"], "verbs": ["get"]},
            ],
        }
        r_up1 = self.run_kubectl("replace", "-n", self.ns, "-f", "-", stdin=role_get_only)
        expect(r_up1.returncode == 0, f"update role get-only: {r_up1.stderr}")
        self.server.sync_rbac()

        self.server.clear_requests()
        r_pf_get_only = self.run_kubectl(
            "port-forward",
            "-n",
            self.ns,
            "pod/pf-pod",
            ":8080",
            kubeconfig=ro_kc,
            extra_env={"KUBECTL_PORT_FORWARD_WEBSOCKETS": "true"},
            timeout=15,
        )
        expect_fail(r_pf_get_only, "RBAC pods/portforward denied (get without create)")
        self._expect_request(
            self.server.get_requests(),
            pf_path,
            method="GET",
            statuses=(403,),
            request_upgrade_lower="websocket",
            context="RBAC pods/portforward 403 (get-only WS GET requires create too)",
        )

        # 4b. Grant ONLY `create` on pods/portforward (no `get`): WebSocket GET MUST be 403,
        #     and kubectl falls back to POST SPDY/3.1 -> 101 across ALL kubectl versions!
        role_create_only = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "pf-rbac-role"},
            "rules": [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]},
                {"apiGroups": [""], "resources": ["pods/portforward"], "verbs": ["create"]},
            ],
        }
        r_up1b = self.run_kubectl("replace", "-n", self.ns, "-f", "-", stdin=role_create_only)
        expect(r_up1b.returncode == 0, f"update role create-only: {r_up1b.stderr}")
        self.server.sync_rbac()

        self.server.clear_requests()
        with self.start_bg_kubectl(
            "pf-rbac-create-only",
            "port-forward",
            "-n",
            self.ns,
            "pod/pf-pod",
            ":8080",
            kubeconfig=ro_kc,
            extra_env={"KUBECTL_PORT_FORWARD_WEBSOCKETS": "true"},
        ) as bg:
            out = bg.wait_stdout(
                lambda t: 8080 in _parse_forward_ports(t),
                desc="RBAC create-only SPDY fallback port-forward ready",
            )
            local_p = _parse_forward_ports(out)[8080]
            st, _, body = _http_call(local_p, "GET", "/hostname")
            expect(
                st == 200 and body == b"backend-a",
                f"RBAC create-only SPDY fallback traffic failed: {st} {body!r}",
            )
        reqs_create_only = self.server.get_requests()
        self._expect_request(
            reqs_create_only,
            pf_path,
            method="GET",
            statuses=(403,),
            request_upgrade_lower="websocket",
            context="RBAC pods/portforward 403 (create-only WS GET requires get too)",
        )
        self._expect_request(
            reqs_create_only,
            pf_path,
            method="POST",
            statuses=(101,),
            upgrade_lower="spdy/3.1",
            protocol="portforward.k8s.io",
            context="RBAC pods/portforward 101 (create-only SPDY/3.1 fallback)",
        )

        # 5. Grant `get` + `create` on pods/portforward -> WebSocket GET 101 + live traffic works!
        role_pf_allow = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "pf-rbac-role"},
            "rules": [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]},
                {"apiGroups": [""], "resources": ["pods/portforward"], "verbs": ["get", "create"]},
            ],
        }
        r_up2 = self.run_kubectl("replace", "-n", self.ns, "-f", "-", stdin=role_pf_allow)
        expect(r_up2.returncode == 0, f"update role pf-allow: {r_up2.stderr}")
        self.server.sync_rbac()

        self.server.clear_requests()
        with self.start_bg_kubectl(
            "pf-rbac-allow",
            "port-forward",
            "-n",
            self.ns,
            "pod/pf-pod",
            ":8080",
            kubeconfig=ro_kc,
            extra_env={"KUBECTL_PORT_FORWARD_WEBSOCKETS": "true"},
        ) as bg:
            out = bg.wait_stdout(
                lambda t: 8080 in _parse_forward_ports(t),
                desc="RBAC-granted port-forward ready",
            )
            local_p = _parse_forward_ports(out)[8080]
            st, _, body = _http_call(local_p, "GET", "/hostname")
            expect(
                st == 200 and body == b"backend-a",
                f"RBAC-granted port-forward traffic failed: {st} {body!r}",
            )
        self._expect_request(
            self.server.get_requests(),
            pf_path,
            method="GET",
            statuses=(101,),
            upgrade_lower="websocket",
            protocols=WS_PF_PROTOCOLS,
            context="RBAC pods/portforward 101 (get+create WS GET upgrade)",
        )

        # 6. RBAC on pods/proxy and services/proxy: 403 without grant -> 200 with grant.
        pod_proxy_url = f"/api/v1/namespaces/{self.ns}/pods/pf-pod:{self.backend_a_port}/proxy/hostname"
        svc_proxy_url = f"/api/v1/namespaces/{self.ns}/services/pf-svc:80/proxy/hostname"

        self.server.clear_requests()
        r_pp_deny = self.run_kubectl("get", "--raw", pod_proxy_url, kubeconfig=ro_kc)
        expect_fail(r_pp_deny, "RBAC pods/proxy denied")
        r_sp_deny = self.run_kubectl("get", "--raw", svc_proxy_url, kubeconfig=ro_kc)
        expect_fail(r_sp_deny, "RBAC services/proxy denied")
        reqs_deny = self.server.get_requests()
        self._expect_request(reqs_deny, pod_proxy_url, statuses=(403,), context="RBAC pods/proxy 403")
        self._expect_request(reqs_deny, svc_proxy_url, statuses=(403,), context="RBAC services/proxy 403")

        role_proxy_allow = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "pf-rbac-role"},
            "rules": [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]},
                {"apiGroups": [""], "resources": ["pods/portforward"], "verbs": ["get", "create"]},
                {"apiGroups": [""], "resources": ["pods/proxy", "services/proxy"], "verbs": ["get"]},
            ],
        }
        r_up3 = self.run_kubectl("replace", "-n", self.ns, "-f", "-", stdin=role_proxy_allow)
        expect(r_up3.returncode == 0, f"update role proxy-allow: {r_up3.stderr}")
        self.server.sync_rbac()

        self.server.clear_requests()
        r_pp_ok = self.run_kubectl("get", "--raw", pod_proxy_url, kubeconfig=ro_kc)
        expect(
            r_pp_ok.returncode == 0 and r_pp_ok.stdout.strip() == "backend-a",
            f"RBAC pods/proxy after grant failed: rc={r_pp_ok.returncode} out={r_pp_ok.stdout!r} err={r_pp_ok.stderr!r}",
        )
        r_sp_ok = self.run_kubectl("get", "--raw", svc_proxy_url, kubeconfig=ro_kc)
        expect(
            r_sp_ok.returncode == 0 and r_sp_ok.stdout.strip() == "backend-a",
            f"RBAC services/proxy after grant failed: rc={r_sp_ok.returncode} out={r_sp_ok.stdout!r} err={r_sp_ok.stderr!r}",
        )
        reqs_ok = self.server.get_requests()
        self._expect_request(reqs_ok, pod_proxy_url, statuses=(200,), context="RBAC pods/proxy 200")
        self._expect_request(reqs_ok, svc_proxy_url, statuses=(200,), context="RBAC services/proxy 200")

        return (
            "404 missing pod + Pending timeout + RBAC pods/portforward (403 -> get-only 403 -> 101) "
            "+ pods/proxy & services/proxy (403 -> 200) OK"
        )

    def run_all(self) -> bool:
        self._setup_fixtures()
        tests = [
            ("pod-port-forward-websocket-concurrent", self.test_01_pod_port_forward_websocket_concurrent),
            ("pod-port-forward-spdy-concurrent", self.test_02_pod_port_forward_spdy_concurrent),
            ("multi-port-and-closed-port-isolation", self.test_03_multi_port_and_closed_port_isolation),
            ("port-forward-service-and-deployment", self.test_04_port_forward_service_and_deployment),
            ("kubectl-proxy-and-proxy-subresources", self.test_05_kubectl_proxy_and_proxy_subresources),
            ("error-paths-and-rbac", self.test_06_error_paths_and_rbac),
        ]
        for name, fn in tests:
            self.check(name, fn)
        return self.failed == 0


def _expected_pf_proxy_baseline(
    slots: list[str],
) -> tuple[frozenset[str], frozenset[str], dict[str, int]]:
    """Validate the independently pinned 10 API-profile + 23 NODES-profile
    `GROUPS['port-forward-proxy']` step IDs against BOTH
    `GROUPS['port-forward-proxy'].build()` and the pinned `control-plane` and
    `full-cluster` golden transcripts."""
    expect(
        len(EXPECTED_PF_PROXY_APISERVER_STEP_IDS) == 10
        and len(EXPECTED_PF_PROXY_NODES_STEP_IDS) == 23
        and EXPECTED_PF_PROXY_APISERVER_STEP_IDS.isdisjoint(EXPECTED_PF_PROXY_NODES_STEP_IDS),
        "frozen port-forward-proxy baseline sets must partition 10 apiserver + 23 nodes = 33 steps",
    )
    all_expected = EXPECTED_PF_PROXY_APISERVER_STEP_IDS | EXPECTED_PF_PROXY_NODES_STEP_IDS

    golden_rcs: dict[str, int] | None = None
    for slot in slots:
        cp_path = GOLDEN_CONTROL_PLANE_DIR / f"kubectl-{slot}.json"
        expect(cp_path.is_file(), f"missing control-plane port-forward-proxy golden: {cp_path}")
        cp = json.loads(cp_path.read_text(encoding="utf-8"))
        cp_steps = cp.get("steps") or []
        cp_ids = [str(s.get("id", "")) for s in cp_steps]
        expect(
            len(cp_ids) == len(frozenset(cp_ids)) and frozenset(cp_ids) == all_expected,
            f"control-plane golden {cp_path.name} drifted from 33-step baseline",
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
            frozenset(cp_passed) == EXPECTED_PF_PROXY_APISERVER_STEP_IDS,
            f"control-plane golden {cp_path.name} pass set mismatch: {sorted(cp_passed)}",
        )
        expect(
            frozenset(cp_skipped) == EXPECTED_PF_PROXY_NODES_STEP_IDS,
            f"control-plane golden {cp_path.name} skip set mismatch: {sorted(cp_skipped)}",
        )
        if golden_rcs is None:
            golden_rcs = slot_rcs
        else:
            expect(
                slot_rcs == golden_rcs,
                f"control-plane golden {cp_path.name} rc map differs across slots: {slot_rcs} vs {golden_rcs}",
            )

        # Cross-check full-cluster golden: 33 passing for <= 1.37; 29 passing + 4 SPDY skips for >= 1.38.
        fc_path = GOLDEN_FULL_CLUSTER_DIR / f"kubectl-{slot}.json"
        expect(fc_path.is_file(), f"missing full-cluster port-forward-proxy golden: {fc_path}")
        fc = json.loads(fc_path.read_text(encoding="utf-8"))
        fc_steps = fc.get("steps") or []
        fc_ids = [str(s.get("id", "")) for s in fc_steps]
        expect(
            len(fc_ids) == len(frozenset(fc_ids)) and frozenset(fc_ids) == all_expected,
            f"full-cluster golden {fc_path.name} drifted from 33-step baseline",
        )
        fc_passed = frozenset(str(s["id"]) for s in fc_steps if s.get("status") == "pass")
        fc_skipped = frozenset(str(s["id"]) for s in fc_steps if s.get("status") == "skip")
        if _slot_minor(slot) <= 37:
            expect(
                fc_passed == all_expected and not fc_skipped,
                f"full-cluster golden {fc_path.name} expected 33 passing steps, got pass={len(fc_passed)} skip={len(fc_skipped)}",
            )
        else:
            expect(
                fc_passed == (all_expected - EXPECTED_PF_PROXY_MINOR_38_SPDY_SKIPS)
                and fc_skipped == EXPECTED_PF_PROXY_MINOR_38_SPDY_SKIPS,
                f"full-cluster golden {fc_path.name} expected 29 pass + 4 minor-38 SPDY skips, "
                f"got pass={len(fc_passed)} skip={sorted(fc_skipped)}",
            )

    if golden_rcs is None:
        raise AssertionError("no kubectl slots selected for port-forward-proxy baseline")

    group = GROUPS["port-forward-proxy"]
    built = group.build()
    built_ids = [s.id for s in built]
    expect(
        len(built_ids) == len(frozenset(built_ids)) and frozenset(built_ids) == all_expected,
        f"GROUPS['port-forward-proxy'].build() drifted from 33-step baseline: "
        f"missing={sorted(all_expected - frozenset(built_ids))} "
        f"extra={sorted(frozenset(built_ids) - all_expected)}",
    )
    built_api = frozenset(s.id for s in built if s.requires == API)
    built_nodes = frozenset(s.id for s in built if s.requires == NODES)
    expect(
        built_api == EXPECTED_PF_PROXY_APISERVER_STEP_IDS,
        f"GROUPS['port-forward-proxy'] API-profile steps drifted: {sorted(built_api)}",
    )
    expect(
        built_nodes == EXPECTED_PF_PROXY_NODES_STEP_IDS,
        f"GROUPS['port-forward-proxy'] NODES-profile steps drifted: {sorted(built_nodes)}",
    )
    return EXPECTED_PF_PROXY_APISERVER_STEP_IDS, EXPECTED_PF_PROXY_NODES_STEP_IDS, golden_rcs


def run_registered_pf_proxy_group(
    server: HarnessServer,
    slots: list[str],
    bins: dict[str, tuple[str, Path]],
    versions: dict,
    workdir: Path,
    guard: SignalGuard,
    *,
    verbose: bool = False,
) -> tuple[int, int, list[str]]:
    """Execute the repository's registered `port-forward-proxy` capability group
    from `tools/kubectl-skew-harness` (`--profile apiserver`) verbatim against
    the live `HarnessServer` for every selected kubectl slot."""
    group = GROUPS["port-forward-proxy"]
    expected_pass_ids, expected_skip_ids, golden_rcs = _expected_pf_proxy_baseline(slots)
    skew_work = workdir / "skew-pf-proxy-work"
    skew_out = workdir / "skew-pf-proxy-out"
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
        f"==> [test-kubectl-port-forward-proxy] running registered skew-harness group '{group.name}' "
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
        failures.append(
            f"skew-pf-proxy: expected {len(slots)} slot results, got {len(results)}"
        )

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
            failures.append(
                f"{client_id} ({ver}) skew-pf-proxy missing transcript: {transcript_path}"
            )
        else:
            transcript = json.loads(transcript_path.read_text(encoding="utf-8"))
            if transcript.get("error"):
                step_failures += 1
                failures.append(
                    f"{client_id} ({ver}) skew-pf-proxy prepare: {transcript['error']}"
                )
            for step in transcript.get("steps", []):
                step_id = str(step.get("id", ""))
                status = step.get("status")
                if status == "pass":
                    step_rc = step.get("rc")
                    expected_rc = golden_rcs.get(step_id)
                    # `proxy-stop` (`bg_stop`, `compare="none"`) sends SIGINT;
                    # accept either -2 (SIGINT) or 0 (clean signal catch).
                    rc_ok = (
                        expected_rc is None
                        or step_rc == expected_rc
                        or (step_id == "proxy-stop" and step_rc in (-2, 0))
                    )
                    if not rc_ok:
                        failed_ids.add(step_id)
                        step_failures += 1
                        err_snip = str(step.get("stderr") or "").strip().replace("\n", " | ")[:240]
                        detail = f"expected rc={expected_rc}, got rc={step_rc!r}"
                        if err_snip:
                            detail = f"{detail} [stderr: {err_snip}]"
                        failures.append(f"{client_id} ({ver}) skew-pf-proxy/{step_id}: {detail}")
                    elif step_id in passed_ids:
                        step_failures += 1
                        failures.append(
                            f"{client_id} ({ver}) skew-pf-proxy/{step_id}: duplicate pass"
                        )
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
                    failures.append(f"{client_id} ({ver}) skew-pf-proxy/{step_id}: {detail}")
                elif status == "skip":
                    skipped_ids.add(step_id)
                    reason = str(step.get("reason") or step.get("skip_reason") or "").strip()
                    if step_id not in expected_skip_ids or reason != "profile lacks: controllers, nodes":
                        step_failures += 1
                        failures.append(
                            f"{client_id} ({ver}) skew-pf-proxy/{step_id}: "
                            f"unexpected skip (reason={reason!r})"
                        )
                else:
                    step_failures += 1
                    failures.append(
                        f"{client_id} ({ver}) skew-pf-proxy/{step_id}: unexpected status {status!r}"
                    )

            missing_pass = sorted(expected_pass_ids - passed_ids - failed_ids)
            if missing_pass:
                step_failures += len(missing_pass)
                failures.append(
                    f"{client_id} ({ver}) skew-pf-proxy missing expected apiserver step(s): {missing_pass}"
                )
            unexpected_pass = sorted(passed_ids - expected_pass_ids)
            if unexpected_pass:
                step_failures += len(unexpected_pass)
                failures.append(
                    f"{client_id} ({ver}) skew-pf-proxy unexpected passing step(s): {unexpected_pass}"
                )
            missing_skip = sorted(expected_skip_ids - skipped_ids)
            if missing_skip:
                step_failures += len(missing_skip)
                failures.append(
                    f"{client_id} ({ver}) skew-pf-proxy missing expected NODES-gated step(s): {missing_skip}"
                )

        passed += len(passed_ids & expected_pass_ids)
        if row.get("cleanup_errors"):
            for ce in row["cleanup_errors"]:
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-pf-proxy cleanup: {ce}")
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
                    f"{client_id} ({ver}) skew-pf-proxy status={row['status']} "
                    f"(pass={row['pass']}/{len(expected_pass_ids)}, "
                    f"skip={row['skip']}/{len(expected_skip_ids)}, fail={row['fail']})"
                )
        failed += step_failures

    expected_clients = {f"kubectl-{s}" for s in slots}
    if seen_clients != expected_clients:
        failed += 1
        failures.append(
            f"skew-pf-proxy client set mismatch: expected={sorted(expected_clients)} got={sorted(seen_clients)}"
        )

    if summary["overall"] != "PASS" and failed == 0:
        failed += 1
        failures.append(f"skew-pf-proxy overall status={summary['overall']}")

    return passed, failed, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="RustKube Phase-1 test-kubectl-port-forward-proxy gate"
    )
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
    all_observed_upgrades: set[str] = set()
    t0 = time.monotonic()

    with SignalGuard() as guard:
        try:
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-pf-proxy-") as td:
                workdir = Path(td)
                pod_ip = _detect_pod_ipv4()
                with (
                    PodBackendServer("backend-a", pod_ip) as backend_a,
                    PodBackendServer("backend-b", pod_ip) as backend_b,
                ):
                    with HarnessServer(
                        Path(args.harness_bin),
                        workdir,
                        guard=guard,
                        pod_backend_ports={8080: backend_a.port, 8081: backend_b.port},
                    ) as server:
                        print(
                            f"==> [test-kubectl-port-forward-proxy] live rk-apiserver "
                            f"(RBAC + admission + mTLS node_proxy) ready at {server.url} "
                            f"-> kubelet {server.kubelet_url} (node={server.node_name}, "
                            f"pod_ip={pod_ip}, 8080->127.0.0.1:{backend_a.port}, "
                            f"8081->127.0.0.1:{backend_b.port})",
                            flush=True,
                        )
                        for slot in slots:
                            ver, kbin = bins[slot]
                            print(
                                f"==> [test-kubectl-port-forward-proxy] testing kubectl {slot} ({ver})",
                                flush=True,
                            )
                            runner = Runner(
                                server,
                                slot,
                                ver,
                                kbin,
                                workdir,
                                pod_ip,
                                backend_a.port,
                                backend_b.port,
                            )
                            runner.run_all()
                            total_pass += runner.passed
                            total_fail += runner.failed
                            all_failures.extend(runner.failures)
                            all_observed_upgrades.update(runner.observed_upgrades)
                            if not {"websocket", "spdy/3.1"}.issubset(runner.observed_upgrades):
                                total_fail += 1
                                all_failures.append(
                                    f"kubectl {slot} ({ver}): expected both WebSocket and SPDY/3.1 "
                                    f"upgrades to be exercised, observed={sorted(runner.observed_upgrades)}"
                                )

                        if not {"websocket", "spdy/3.1"}.issubset(all_observed_upgrades):
                            total_fail += 1
                            all_failures.append(
                                f"expected both WebSocket and SPDY/3.1 upgrades to be exercised, "
                                f"observed={sorted(all_observed_upgrades)}"
                            )

                        skew_pass, skew_fail, skew_failures = run_registered_pf_proxy_group(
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
                f"test-kubectl-port-forward-proxy: interrupted by {signal.Signals(exc.signum).name}; "
                "harness process group cleaned up",
                file=sys.stderr,
                flush=True,
            )
            return exc.exit_code

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}" for s in slots)
    upgrades = ", ".join(sorted(all_observed_upgrades)) or "none"
    print(
        f"==> [test-kubectl-port-forward-proxy] summary: {total_pass} passed, {total_fail} failed "
        f"({elapsed}s) [{tested}] [upgrades: {upgrades}]"
    )
    if all_failures:
        print("FAILURES:", file=sys.stderr)
        for f in all_failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
