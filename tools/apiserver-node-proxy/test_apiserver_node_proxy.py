#!/usr/bin/env python3
"""Release gate for build-graph node `rk-apiserver-node-proxy`.

Runs the shipped release `rustkube-server-single` (`--fake-runtime`, node on
this host's routable address) and drives every upgrade-aware connect
subresource with the real pinned `kubectl` v1.37.3:

  * discovery: `pods/{log,exec,attach,portforward,proxy}`, `nodes/proxy`,
    `services/proxy` advertised in `/api/v1` with upstream's verbs; the Node
    publishes `status.daemonEndpoints.kubeletEndpoint.Port` and its
    `InternalIP`.
  * kubelet TLS: the embedded kubelet endpoint presents a cluster-CA-signed
    serving certificate for the node IP (verified here with the cluster CA
    only), refuses anonymous clients, and the API server refuses rogue
    "kubelets" -- one self-signed, one cluster-CA-signed for the wrong IP
    SAN: kubectl gets the proxy's `502 error dialing backend` certificate
    error, the rogue listener accepted the TCP connection and saw a failed
    handshake, and no handshake completed / no application byte arrived.
  * HTTPS proxy backends are verified, never skipped: a backend signed by
    the `--proxy-backend-ca` bundle is reached over `https:`, a self-signed
    one is refused the same way as the rogue kubelets.
  * `kubectl logs` (+ `--previous` error), `kubectl exec` with stdout /
    stderr / stdin / exit codes, `kubectl attach -i` and `kubectl
    port-forward`, each over WebSocket (forced on, and the `-v=7` request log
    must show the WebSocket upgrade GET answered `101` with no SPDY POST and
    no fallback) and over SPDY/3.1 (`KUBECTL_*_WEBSOCKETS=false`: only the
    SPDY upgrade POST); raw WebSocket v5 / v4 and SPDY/3.1 handshakes.
  * `kubectl get --raw` through `nodes/<n>/proxy`, `pods/<p>:<port>/proxy`
    and `services/<s>:<port>/proxy` (pod / service backends are an HTTP
    server of this harness on the node address).
  * RBAC on the exact subresource verb before any upgrade or dial: a
    ServiceAccount token with only get/list on pods, services and nodes gets
    `403` on every subresource (kubectl and raw WebSocket / SPDY upgrades;
    no backend request); `get pods/exec` alone still cannot exec (`create`
    is required); after granting the subresources everything succeeds.
  * clean SIGTERM shutdown (exit 0) of a server that was still running.

The run passes only when it recorded exactly `EXPECTED_CHECKS`. The default
temp work dir is removed on exit (a `--work-dir` is kept). Verdicts never rely
on Python `assert` (the gate is also run with `PYTHONOPTIMIZE=1/2`).
`--self-test` runs the offline unit tests.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import http.server
import io
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import unittest
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Callable
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
SKEW_DIR = SCRIPT_DIR.parent / "kubectl-skew-harness"

KUBECTL_SLOT = "1.37"
KUBECTL_VERSION = "v1.37.3"
NODE_NAME = "rk-np-gate"
NS = "default"
FAKE_LOG_LINE = "rustkube fake runtime: started container app"

PROXY_VERBS = {"create", "delete", "get", "patch", "update"}
STREAM_VERBS = {"create", "get"}
# Upstream v1.37 `/api/v1` connect subresources and their verbs.
EXPECTED_SUBRESOURCES: dict[str, set[str]] = {
    "pods/log": {"get"},
    "pods/exec": STREAM_VERBS,
    "pods/attach": STREAM_VERBS,
    "pods/portforward": STREAM_VERBS,
    "pods/proxy": PROXY_VERBS,
    "nodes/proxy": PROXY_VERBS,
    "services/proxy": PROXY_VERBS,
}


# Stable check IDs: a run passes only when it recorded each exactly once.
EXPECTED_CHECKS: tuple[str, ...] = (
    "server-start",
    "discovery",
    "node-status",
    "kubelet-tls",
    "rogue-kubelet-self-signed",
    "rogue-kubelet-wrong-san",
    "workloads",
    "https-backend",
    "logs",
    "exec-websocket",
    "attach-websocket",
    "port-forward-websocket",
    "exec-spdy",
    "attach-spdy",
    "port-forward-spdy",
    "raw-proxies",
    "raw-upgrades",
    "rbac-forbidden",
    "rbac-get-exec-only",
    "rbac-granted",
    "sigterm-exit-0",
)
MODES = ("websocket", "spdy")


class GateFailure(Exception):
    pass


class GateInterrupted(BaseException):
    """Raised on SIGTERM/SIGINT so `finally:` teardown and `WorkDir.__exit__`
    always run before the process exits."""

    def __init__(self, signum: int) -> None:
        self.signum = signum
        try:
            name = signal.Signals(signum).name
        except ValueError:
            name = str(signum)
        super().__init__(f"interrupted by {name} ({signum})")


class SignalGuard:
    """SIGTERM/SIGINT bookkeeping for the gate (R3 P1-6).

    The first signal is remembered (`received`: it decides the report and the
    `128 + signum` exit status) and turned into ONE `GateInterrupted`, raised
    at most once per run so the code that catches it can always finish
    teardown. Inside `deferred()` (teardown: killing the server process
    group, reaping, removing the owned work dir, publishing the report) a
    signal is only recorded; the interruption is raised when the outermost
    deferred section ends, never in the middle of teardown."""

    def __init__(self) -> None:
        self.received: int | None = None
        self.raised = False
        self.depth = 0

    def handle(self, signum: int, _frame: Any) -> None:
        self.note(signum)
        if self.depth == 0:
            self._raise_once()

    def note(self, signum: int) -> None:
        if self.received is None:
            self.received = signum

    def _raise_once(self) -> None:
        if self.received is not None and not self.raised:
            self.raised = True
            raise GateInterrupted(self.received)

    @contextlib.contextmanager
    def deferred(self) -> Iterator[None]:
        self.depth += 1
        try:
            yield
        finally:
            self.depth -= 1
            if self.depth == 0:
                self._raise_once()


def shielded(guard: SignalGuard | None, fn: Callable[[], Any]) -> Any:
    """Runs `fn` to completion with termination signals deferred. An
    interruption raised before the shield is up (a signal landing exactly at
    `finally:` entry) or when it comes down is recorded and `fn` is run (again:
    teardown steps are idempotent) until it has completed once."""
    if guard is None:
        return fn()
    result: Any = None
    done = False
    while not done:
        try:
            with guard.deferred():
                result = fn()
                done = True
        except GateInterrupted as e:
            guard.note(e.signum)
    return result


@contextlib.contextmanager
def install_signal_handlers(guard: SignalGuard) -> Iterator[SignalGuard]:
    """Route SIGTERM and SIGINT to `guard` for the duration of the run."""
    prev: dict[int, Any] = {}
    for sig in (signal.SIGTERM, signal.SIGINT):
        prev[sig] = signal.getsignal(sig)
        signal.signal(sig, guard.handle)
    try:
        yield guard
    finally:
        for sig, old in prev.items():
            signal.signal(sig, old)


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise GateFailure(msg)


def log(msg: str) -> None:
    print(f"[apiserver-node-proxy] {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------- pure helpers


def subresource_verbs(discovery: dict[str, Any]) -> dict[str, set[str]]:
    """`name -> verbs` of the subresources in an `/api/v1` APIResourceList."""
    out: dict[str, set[str]] = {}
    for r in discovery.get("resources", []):
        name = r.get("name", "")
        if "/" in name:
            out[name] = set(r.get("verbs", []))
    return out


def discovery_problems(discovery: dict[str, Any]) -> list[str]:
    have = subresource_verbs(discovery)
    problems = []
    for name, verbs in EXPECTED_SUBRESOURCES.items():
        if name not in have:
            problems.append(f"{name} missing")
        elif have[name] != verbs:
            problems.append(f"{name} verbs {sorted(have[name])} != {sorted(verbs)}")
    return problems


def parse_head(raw: bytes) -> tuple[int, dict[str, str]]:
    """Status code and lower-cased headers of an HTTP/1.1 response head."""
    text = raw.decode("latin-1")
    lines = text.split("\r\n")
    m = re.match(r"HTTP/1\.[01] (\d{3})", lines[0])
    if not m:
        raise GateFailure(f"malformed response head: {lines[0]!r}")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return int(m.group(1)), headers


FORWARDING_RE = re.compile(r"Forwarding from 127\.0\.0\.1:(\d+) -> (\d+)")


def forwarded_port(line: str) -> int | None:
    m = FORWARDING_RE.search(line)
    return int(m.group(1)) if m else None


def kubeconfig_credentials(text: str) -> dict[str, str]:
    """`server` and the base64 `certificate-authority-data`,
    `client-certificate-data`, `client-key-data` of a single-user kubeconfig."""
    out = {}
    for key in ("server", "certificate-authority-data", "client-certificate-data", "client-key-data"):
        m = re.search(rf"^\s*{re.escape(key)}:\s*(\S+)\s*$", text, re.MULTILINE)
        if m:
            out[key] = m.group(1).strip("\"'")
    return out


def ws_frame(opcode: int, payload: bytes) -> bytes:
    """A masked client WebSocket frame."""
    mask = secrets.token_bytes(4)
    n = len(payload)
    if n < 126:
        head = struct.pack("!BB", 0x80 | opcode, 0x80 | n)
    elif n < 1 << 16:
        head = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, n)
    else:
        head = struct.pack("!BBQ", 0x80 | opcode, 0x80 | 127, n)
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def ws_read_frames(buf: bytearray) -> list[tuple[int, bytes]]:
    """Consumes complete unmasked server frames from `buf`."""
    frames = []
    while len(buf) >= 2:
        opcode, n = buf[0] & 0x0F, buf[1] & 0x7F
        off = 2
        if n == 126:
            if len(buf) < 4:
                break
            n, off = struct.unpack("!H", bytes(buf[2:4]))[0], 4
        elif n == 127:
            if len(buf) < 10:
                break
            n, off = struct.unpack("!Q", bytes(buf[2:10]))[0], 10
        if len(buf) < off + n:
            break
        frames.append((opcode, bytes(buf[off : off + n])))
        del buf[: off + n]
    return frames


def verdict_problems(checks: list[str]) -> list[str]:
    """Why a run that recorded `checks` is not a PASS: every check of
    `EXPECTED_CHECKS` exactly once and nothing else."""
    problems = [f"check {c} missing" for c in EXPECTED_CHECKS if c not in checks]
    for c in dict.fromkeys(checks):
        if c not in EXPECTED_CHECKS:
            problems.append(f"unexpected check {c}")
        elif checks.count(c) > 1:
            problems.append(f"check {c} recorded {checks.count(c)} times")
    return problems


CERT_ERROR_RE = re.compile(r"certificate|UnknownIssuer|NotValidForName|handshake|\btls\b", re.IGNORECASE)


def tls_rejection_problems(rc: int, stderr: str, stats: dict[str, int]) -> list[str]:
    """Why a proxied request to a backend with an untrusted or mismatched
    certificate was not refused the expected way. kubectl must fail with the
    proxy's `502 BadGateway: error dialing backend: <certificate error>`
    (not some unrelated error such as NotFound), and the backend listener must
    have accepted >= 1 TCP connection and seen >= 1 failed handshake, with no
    completed handshake and no application byte."""
    problems = []
    if rc == 0:
        problems.append("kubectl succeeded")
    if "BadGateway" not in stderr or "error dialing backend" not in stderr:
        problems.append("no `(BadGateway): error dialing backend` in stderr")
    if not CERT_ERROR_RE.search(stderr):
        problems.append("no certificate / TLS verification error in stderr")
    if "notfound" in stderr.lower().replace(" ", ""):
        problems.append("stderr reports NotFound")
    if stats.get("accepted", 0) < 1:
        problems.append("backend accepted no TCP connection")
    if stats.get("handshakes_failed", 0) < 1:
        problems.append("backend saw no failed TLS handshake")
    if stats.get("handshakes_ok", 0) != 0:
        problems.append(f"{stats['handshakes_ok']} TLS handshakes completed")
    if stats.get("requests", 0) != 0 or stats.get("app_bytes", 0) != 0:
        problems.append(f"backend received {stats.get('requests', 0)} requests / "
                        f"{stats.get('app_bytes', 0)} application bytes")
    return problems


REQUEST_RE = re.compile(r'"Request" verb="([A-Z]+)" url="([^"]*)" headers=<\n(.*?)\n\s*>', re.DOTALL)
RESPONSE_RE = re.compile(r'"Response" status="([^"]*)"')
FALLBACK_RE = re.compile(r"RemoteCommand fallback|fallback to secondary dialer", re.IGNORECASE)


def upgrade_requests(stderr: str, sub: str) -> list[tuple[str, str, str]]:
    """`(verb, transport, response status)` of each request to the `sub`
    subresource (`exec`, `attach`, `portforward`) in a kubectl `-v=7` log.
    The transport is `websocket` (`Sec-Websocket-Protocol` header), `spdy`
    (`X-Stream-Protocol-Version`) or `plain`."""
    out = []
    for m in REQUEST_RE.finditer(stderr):
        verb, url, headers = m.groups()
        if not url.split("?", 1)[0].endswith("/" + sub):
            continue
        h = headers.lower()
        kind = ("websocket" if "sec-websocket-protocol:" in h
                else "spdy" if "x-stream-protocol-version:" in h else "plain")
        resp = RESPONSE_RE.search(stderr, m.end())
        out.append((verb, kind, resp.group(1) if resp else ""))
    return out


def transport_problems(stderr: str, mode: str, sub: str) -> list[str]:
    """Why a kubectl `-v=7` log does not prove that `sub` ran over `mode`:
    exactly one upgrade request (WebSocket GET or SPDY POST) answered `101`,
    no request over the other transport, no fallback."""
    want = ("GET", "websocket") if mode == "websocket" else ("POST", "spdy")
    reqs = upgrade_requests(stderr, sub)
    problems = []
    if [(v, k) for v, k, _ in reqs] != [want]:
        problems.append(f"{sub} requests {reqs}, want exactly one {want[0]} {mode} upgrade")
    elif not reqs[0][2].startswith("101"):
        problems.append(f"{sub} {mode} upgrade answered {reqs[0][2]!r}, want 101")
    if FALLBACK_RE.search(stderr):
        problems.append(f"{sub} logged a transport fallback")
    return problems


def stop_process(proc: subprocess.Popen[Any], what: str, timeout: float = 60, group: bool = False) -> None:
    """SIGTERMs a still-running `proc` and requires exit 0. A process that
    already exited fails: the shutdown being verified must be observed."""
    rc = proc.poll()
    if rc is not None:
        raise GateFailure(f"{what} already exited with status {rc} before SIGTERM")
    proc.send_signal(signal.SIGTERM)
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        if group:
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
        proc.wait()
        raise GateFailure(f"{what} did not exit within {timeout:.0f}s of SIGTERM") from None
    check(rc == 0, f"{what} exited {rc} on SIGTERM")


class WorkDir:
    """The gate's work directory: an explicit `--work-dir` is kept; the
    default fresh temp dir is removed on exit, pass or fail."""

    def __init__(self, path: str | None) -> None:
        self.owned = path is None
        self.path = Path(tempfile.mkdtemp(prefix="rk-np-gate-")) if path is None else Path(path)

    def enter(self) -> Path:
        self.path.mkdir(parents=True, exist_ok=True)
        return self.path

    def __enter__(self) -> Path:
        return self.enter()

    def __exit__(self, *_exc: Any) -> None:
        self.remove()

    def remove(self) -> None:
        """Removes an owned work dir (idempotent); an explicit one is kept."""
        if self.owned and self.path.exists():
            try:
                shutil.rmtree(self.path)
            except OSError as e:
                raise GateFailure(f"could not remove owned work dir {self.path}: {e}") from e
            if self.path.exists():
                raise GateFailure(f"owned work dir still exists after removal: {self.path}")


def openssl(*argv: str) -> None:
    subprocess.run(["openssl", *argv], check=True, capture_output=True, timeout=30)


def make_cert(work: Path, name: str, san: str = "", ca: tuple[Path, Path] | None = None,
              is_ca: bool = False) -> tuple[Path, Path]:
    """An ECDSA P-256 `(cert, key)` pair from `openssl`: self-signed, or
    signed by `ca = (ca.crt, ca.key)`; a server leaf for `san` unless
    `is_ca`."""
    cert, key = work / f"{name}.crt", work / f"{name}.key"
    exts = (["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign"] if is_ca else
            [f"subjectAltName={san}", "basicConstraints=critical,CA:FALSE",
             "keyUsage=critical,digitalSignature", "extendedKeyUsage=serverAuth"])
    newkey = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(key),
              "-subj", f"/CN={name}"]
    if ca is None:
        openssl("req", "-x509", *newkey, "-days", "1", *[a for e in exts for a in ("-addext", e)], "-out", str(cert))
    else:
        csr, ext = work / f"{name}.csr", work / f"{name}.ext"
        ext.write_text("\n".join(exts) + "\n")
        openssl("req", "-new", *newkey, "-out", str(csr))
        openssl("x509", "-req", "-in", str(csr), "-CA", str(ca[0]), "-CAkey", str(ca[1]),
                "-set_serial", str(secrets.randbits(62) | 1), "-days", "1", "-sha256",
                "-extfile", str(ext), "-out", str(cert))
    return cert, key


def detect_host_ipv4() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.1", 9))
        ip = s.getsockname()[0]
    finally:
        s.close()
    check(not ip.startswith("127.") and ip != "0.0.0.0", f"no routable host IPv4 address (got {ip})")
    return ip


def free_port(host: str = "127.0.0.1") -> int:
    with socket.socket() as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def wait_until(desc: str, timeout: float, fn: Callable[[], Any], interval: float = 0.25) -> Any:
    deadline = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < deadline:
        try:
            last = fn()
        except GateFailure as e:
            last = e
        if last and not isinstance(last, GateFailure):
            return last
        time.sleep(interval)
    raise GateFailure(f"timed out after {timeout:.0f}s waiting for {desc} (last: {last!r})")


# -------------------------------------------------------------------- backends


class Backend:
    """The pod / service HTTP backend: answers `gate-backend <METHOD> <path>`."""

    def __init__(self, host: str) -> None:
        hits: list[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a: Any) -> None:
                pass

            def _answer(self) -> None:
                hits.append(f"{self.command} {self.path}")
                body = f"gate-backend {self.command} {self.path}\n".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _answer

        self.hits = hits
        self.server = http.server.ThreadingHTTPServer((host, 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class TlsListener:
    """A TLS server on `host` (the given cert) that counts accepted TCP
    connections, failed / completed handshakes, requests and post-handshake
    application bytes, and answers any request `200 <body>`. Used as a rogue
    "kubelet" and as the HTTPS proxy backend."""

    def __init__(self, host: str, cert: Path, key: Path, body: bytes) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.accepted = self.handshakes_failed = self.handshakes_ok = self.requests = self.app_bytes = 0
        self.sock = socket.socket()
        self.sock.bind((host, 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        reply = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)

        def serve() -> None:
            while True:
                try:
                    conn, _ = self.sock.accept()
                except OSError:
                    return
                self.accepted += 1
                conn.settimeout(5)
                try:
                    tls = ctx.wrap_socket(conn, server_side=True)
                except (OSError, ssl.SSLError):
                    self.handshakes_failed += 1
                    conn.close()
                    continue
                self.handshakes_ok += 1
                try:
                    data = tls.recv(65536)
                    self.app_bytes += len(data)
                    if data:
                        self.requests += 1
                        tls.sendall(reply)
                except (OSError, ssl.SSLError):
                    pass
                finally:
                    tls.close()

        threading.Thread(target=serve, daemon=True).start()

    def stats(self) -> dict[str, int]:
        return {"accepted": self.accepted, "handshakes_failed": self.handshakes_failed,
                "handshakes_ok": self.handshakes_ok, "requests": self.requests, "app_bytes": self.app_bytes}

    def close(self) -> None:
        self.sock.close()


# ------------------------------------------------------------------ the gate


class Gate:
    def __init__(self, args: argparse.Namespace, work: Path) -> None:
        self.args = args
        self.work = work
        self.node_ip = args.node_ip or detect_host_ipv4()
        self.api_port = free_port()
        self.kubectl_bin = self.resolve_kubectl()
        self.kubeconfig = self.work / "admin.kubeconfig"
        self.server: subprocess.Popen[bytes] | None = None
        self.server_log = self.work / "server.log"
        self.checks: list[str] = []
        self.details: dict[str, str] = {}
        self.children: list[subprocess.Popen[str]] = []
        self.backend: Backend | None = None
        self.listeners: list[TlsListener] = []
        self.backend_ca: tuple[Path, Path] | None = None
        self.server_group_killed = False

    # -- infrastructure

    def resolve_kubectl(self) -> str:
        if self.args.kubectl:
            path = self.args.kubectl
        else:
            sys.path.insert(0, str(SKEW_DIR))
            from skewharness import install  # noqa: PLC0415

            path = str(install.resolve(install.default_cache_dir(), "kubectl", KUBECTL_SLOT))
        out = subprocess.run([path, "version", "--client", "-o", "json"], capture_output=True, text=True, timeout=30)
        got = json.loads(out.stdout or "{}").get("clientVersion", {}).get("gitVersion")
        check(got == KUBECTL_VERSION, f"kubectl {path} is {got}, want {KUBECTL_VERSION}")
        return path

    def passed(self, check_id: str, detail: str) -> None:
        check(check_id in EXPECTED_CHECKS, f"unknown check id {check_id}")
        self.checks.append(check_id)
        self.details[check_id] = detail
        log(f"PASS {check_id}: {detail}")

    def kubectl(
        self,
        *argv: str,
        kubeconfig: Path | None = None,
        env: dict[str, str] | None = None,
        stdin: str | None = None,
        timeout: float = 60,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [self.kubectl_bin, f"--kubeconfig={kubeconfig or self.kubeconfig}",
               f"--cache-dir={self.work / 'kcache'}", *argv]
        full_env = {**os.environ, "HOME": str(self.work), **(env or {})}
        try:
            return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout, env=full_env,
                                  stdin=None if stdin is not None else subprocess.DEVNULL)
        except subprocess.TimeoutExpired as e:
            raise GateFailure(f"kubectl {' '.join(argv)} timed out after {timeout}s: {e.stderr!r}") from e

    def ok(self, *argv: str, **kw: Any) -> str:
        r = self.kubectl(*argv, **kw)
        check(r.returncode == 0, f"kubectl {' '.join(argv)} failed ({r.returncode}): {r.stderr.strip()}")
        return r.stdout

    def start_server(self) -> None:
        # An extra CA bundle for HTTPS proxy backends (`step_https_backend`).
        self.backend_ca = make_cert(self.work, "np-gate-backend-ca", is_ca=True)
        cmd = [self.args.server_bin, "server", "--single-node", "--fake-runtime", "--ephemeral",
               "--data-dir", str(self.work / "data"), "--bind-addr", f"127.0.0.1:{self.api_port}",
               "--no-metrics", "--no-proxy", "--node-name", NODE_NAME, "--node-ip", self.node_ip,
               "--kubeconfig", str(self.kubeconfig), "--proxy-backend-ca", str(self.backend_ca[0])]
        log(f"starting {' '.join(cmd)}")
        with self.server_log.open("wb") as log_fp:
            self.server = subprocess.Popen(cmd, stdout=log_fp, stderr=subprocess.STDOUT,
                                           start_new_session=True)

        def ready() -> bool:
            check(self.server is not None and self.server.poll() is None, "server exited during start-up")
            if not self.kubeconfig.exists():
                return False
            return self.kubectl("get", "--raw", "/readyz", timeout=10).returncode == 0

        wait_until("API /readyz", 90, ready, 0.5)
        creds = kubeconfig_credentials(self.kubeconfig.read_text())
        for key, name in (("certificate-authority-data", "ca.crt"), ("client-certificate-data", "admin.crt"),
                          ("client-key-data", "admin.key")):
            check(key in creds, f"{key} missing from admin kubeconfig")
            (self.work / name).write_bytes(base64.b64decode(creds[key]))
            os.chmod(self.work / name, 0o600)

        def node_ready() -> bool:
            r = self.kubectl("get", "node", NODE_NAME, "-o", "json", timeout=10)
            if r.returncode != 0:
                return False
            conds = json.loads(r.stdout).get("status", {}).get("conditions", [])
            return any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)

        wait_until(f"Node {NODE_NAME} Ready", 90, node_ready, 0.5)
        self.passed("server-start", "server started; Node Ready")

    def stop_server(self) -> None:
        check(self.server is not None, "server never started")
        if self.server is not None:
            stop_process(self.server, "server", group=True)
        self.passed("sigterm-exit-0", "SIGTERM: running server exited 0")

    def cleanup(self) -> None:
        """Idempotent teardown (run under `shielded`, possibly more than once)."""
        for p in self.children:
            if p.poll() is None:
                p.kill()
                p.wait()
        if self.server is not None:
            # Kill the entire process group (even if the leader already exited
            # and left grandchildren behind in its session) exactly once (a
            # second killpg could hit a recycled group id), and reap the server.
            if not self.server_group_killed:
                try:
                    os.killpg(self.server.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.server_group_killed = True
            if self.server.poll() is None:
                self.server.wait()
        if self.backend is not None:
            self.backend.close()
            self.backend = None
        while self.listeners:
            self.listeners.pop().close()

    # -- raw HTTPS / upgrade probes

    def tls_ctx(self, client_cert: bool) -> ssl.SSLContext:
        ctx = ssl.create_default_context(cafile=str(self.work / "ca.crt"))
        if client_cert:
            ctx.load_cert_chain(self.work / "admin.crt", self.work / "admin.key")
        return ctx

    def raw(self, method: str, path: str, headers: dict[str, str], token: str | None = None,
            host: str = "127.0.0.1", port: int | None = None, client_cert: bool | None = None,
            read_body: bool = True) -> tuple[int, dict[str, str], bytes, ssl.SSLSocket]:
        """One request on a fresh TLS connection; for a `101` the socket stays
        open (positioned after the head)."""
        port = port or self.api_port
        ctx = self.tls_ctx(client_cert if client_cert is not None else token is None)
        sock = ctx.wrap_socket(socket.create_connection((host, port), timeout=20), server_hostname=host)
        hdrs = {"Host": f"{host}:{port}", **headers}
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        if "Connection" not in hdrs:
            hdrs["Connection"] = "close"
        req = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
        sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(1)
            if not chunk:
                break
            buf += chunk
        code, rh = parse_head(buf)
        body = b""
        if code != 101 and read_body:
            n = rh.get("content-length")
            while n is None or len(body) < int(n):
                try:
                    chunk = sock.recv(65536)
                except (TimeoutError, ssl.SSLError, OSError):
                    break
                if not chunk:
                    break
                body += chunk
        return code, rh, body, sock

    @staticmethod
    def ws_headers(protocol: str) -> dict[str, str]:
        return {"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
                "Sec-WebSocket-Key": base64.b64encode(secrets.token_bytes(16)).decode(),
                "Sec-WebSocket-Protocol": protocol}

    SPDY_HEADERS = {"Connection": "Upgrade", "Upgrade": "SPDY/3.1", "X-Stream-Protocol-Version": "v4.channel.k8s.io"}

    def ws_exec_collect(self, sock: ssl.SSLSocket, timeout: float = 20) -> dict[int, bytes]:
        chans: dict[int, bytes] = {}
        buf = bytearray()
        deadline = time.monotonic() + timeout
        sock.settimeout(1)
        while time.monotonic() < deadline:
            try:
                chunk = sock.recv(65536)
            except (TimeoutError, socket.timeout):
                continue
            if not chunk:
                break
            buf += chunk
            for opcode, payload in ws_read_frames(buf):
                if opcode == 8:
                    return chans
                if opcode == 2 and payload:
                    chans[payload[0]] = chans.get(payload[0], b"") + payload[1:]
        return chans

    # -- steps

    def step_discovery_and_node(self) -> None:
        disc = json.loads(self.ok("get", "--raw", "/api/v1"))
        problems = discovery_problems(disc)
        check(not problems, f"/api/v1 discovery: {problems}")
        self.passed("discovery", "7 connect subresources with upstream verbs")
        node = json.loads(self.ok("get", "node", NODE_NAME, "-o", "json"))
        self.kubelet_port = node["status"]["daemonEndpoints"]["kubeletEndpoint"]["Port"]
        check(isinstance(self.kubelet_port, int) and self.kubelet_port > 0,
              f"kubeletEndpoint.Port = {self.kubelet_port!r}")
        addrs = {(a["type"], a["address"]) for a in node["status"].get("addresses", [])}
        check(("InternalIP", self.node_ip) in addrs, f"Node addresses {addrs} lack InternalIP {self.node_ip}")
        self.passed("node-status", f"InternalIP {self.node_ip}, kubeletEndpoint.Port {self.kubelet_port}")

    def step_kubelet_tls(self) -> None:
        # Verified with the cluster CA only, hostname check against the node IP.
        ctx = self.tls_ctx(client_cert=False)
        with socket.create_connection((self.node_ip, self.kubelet_port), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname=self.node_ip) as tls:
                cert = tls.getpeercert()
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        subject = dict(x[0] for x in cert.get("subject", ()))
        sans = {v for k, v in cert.get("subjectAltName", ()) if k == "IP Address"}
        check(self.node_ip in sans, f"kubelet serving cert IP SANs {sans} lack {self.node_ip}")
        check(subject.get("commonName") == f"system:node:{NODE_NAME}", f"kubelet cert subject {subject}")
        # A trust store without the cluster CA must not verify it.
        strict = ssl.create_default_context()
        try:
            with socket.create_connection((self.node_ip, self.kubelet_port), timeout=10) as raw:
                with strict.wrap_socket(raw, server_hostname=self.node_ip):
                    pass
            raise GateFailure("kubelet serving cert verified against the system trust store")
        except ssl.SSLCertVerificationError:
            pass
        # Anonymous requests to the kubelet are refused.
        code, _, _, s = self.raw("GET", "/healthz", {}, host=self.node_ip, port=self.kubelet_port, client_cert=False)
        s.close()
        check(code == 401, f"anonymous kubelet /healthz: {code}, want 401")
        self.passed("kubelet-tls", f"cluster-CA-signed serving cert (issuer {issuer.get('commonName')}), "
                    "IP SAN verified, anonymous 401")

    def wait_tls_rejected(self, what: str, r: subprocess.CompletedProcess[str], listener: TlsListener) -> None:
        """`tls_rejection_problems` must clear (the listener thread may count
        the failed handshake just after kubectl returned)."""

        def rejected() -> bool:
            problems = tls_rejection_problems(r.returncode, r.stderr, listener.stats())
            check(not problems, f"{problems}; rc {r.returncode}, stats {listener.stats()}, "
                                f"stderr {r.stderr.strip()[:300]!r}")
            return True

        wait_until(f"{what} refused at the TLS handshake", 10, rejected, 0.1)

    def step_rogue_kubelet(self, case: str, cert: tuple[Path, Path]) -> None:
        """A Node whose "kubelet" presents `cert` for 127.0.0.1: `kubectl
        logs` of a Pod bound to it must fail at the TLS handshake."""
        rogue = TlsListener("127.0.0.1", *cert, b"rogue")
        self.listeners.append(rogue)
        node = f"rogue-{case}"
        self.kubelet_less_node(node, "127.0.0.1", rogue.port)
        pod = self.pod_manifest(f"{node}-pod")
        pod["spec"]["nodeName"] = node
        self.ok("create", "-f", "-", stdin=json.dumps(pod))
        r = self.kubectl("logs", f"{node}-pod")
        self.wait_tls_rejected(f"rogue kubelet ({case})", r, rogue)
        self.ok("delete", "pod", f"{node}-pod", "--grace-period=0", "--force", "--wait=false")
        self.ok("delete", "node", node, "--wait=false")
        self.passed(f"rogue-kubelet-{case}", f"refused at the handshake, no request byte {rogue.stats()} "
                                             f"({r.stderr.strip()[:160]})")

    def step_rogue_kubelets(self) -> None:
        self.step_rogue_kubelet("self-signed", make_cert(self.work, "rogue-self-signed", "IP:127.0.0.1,DNS:rogue"))
        pki = self.work / "data" / "pki"
        check((pki / "ca.key").exists(), f"cluster CA key missing at {pki}")
        # Trusted issuer, wrong IP SAN: the proxy must check the name too.
        self.step_rogue_kubelet("wrong-san", make_cert(self.work, "rogue-wrong-san", "IP:10.9.9.9",
                                                       ca=(pki / "ca.crt", pki / "ca.key")))

    def step_https_backend(self) -> None:
        """`https:` nodes/proxy backends: one signed by the `--proxy-backend-ca`
        bundle is reached; a self-signed one is refused at the handshake."""
        check(self.backend_ca is not None, "backend CA not generated")
        ca = self.backend_ca
        good = TlsListener(self.node_ip, *make_cert(self.work, "https-backend", f"IP:{self.node_ip}", ca=ca),
                           b"gate-https-backend\n")
        bad = TlsListener(self.node_ip, *make_cert(self.work, "https-self-signed", f"IP:{self.node_ip}"),
                          b"rogue\n")
        self.listeners += [good, bad]
        self.kubelet_less_node("https-node", self.node_ip, 1)
        out = self.ok("get", "--raw", f"/api/v1/nodes/https:https-node:{good.port}/proxy/hello")
        check(out == "gate-https-backend\n" and good.requests >= 1,
              f"https: backend signed by --proxy-backend-ca: {out!r} {good.stats()}")
        r = self.kubectl("get", "--raw", f"/api/v1/nodes/https:https-node:{bad.port}/proxy/")
        self.wait_tls_rejected("self-signed https: backend", r, bad)
        self.ok("delete", "node", "https-node", "--wait=false")
        self.passed("https-backend", "--proxy-backend-ca-signed https: backend reached; self-signed one refused "
                                     f"at the handshake {bad.stats()}")

    @staticmethod
    def pod_manifest(name: str, host_network: bool = False, port: int = 8080) -> dict[str, Any]:
        return {
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": NS, "labels": {"app": name}},
            "spec": {
                "hostNetwork": host_network,
                "containers": [{"name": "app", "image": "busybox:1.36", "command": ["sleep", "3600"],
                                "ports": [{"containerPort": port}]}],
            },
        }

    def kubelet_less_node(self, name: str, address: str, port: int) -> None:
        """A Node with no kubelet behind it, as an admin would register one."""
        node = {"apiVersion": "v1", "kind": "Node", "metadata": {"name": name}}
        self.ok("create", "-f", "-", stdin=json.dumps(node))
        status = {"status": {"addresses": [{"type": "InternalIP", "address": address}],
                             "daemonEndpoints": {"kubeletEndpoint": {"Port": port}}}}
        wait_until(f"Node {name} status", 30, lambda: self.kubectl(
            "patch", "node", name, "--subresource=status", "--type=merge",
            "-p", json.dumps(status)).returncode == 0)

    def step_workloads(self) -> None:
        """`web` runs on the embedded kubelet (fake runtime: its pod IP is
        not routable here). The proxy backend is `extweb`, a Pod on a
        kubelet-less Node whose reported pod IP is this host's address,
        where the harness serves HTTP; Service `backend` (selector-less,
        EndpointSlice -> extweb) fronts it. `hostweb` is a hostNetwork pod."""
        backend = Backend(self.node_ip)
        self.backend = backend
        self.ok("create", "-f", "-", stdin=json.dumps(self.pod_manifest("web")))
        self.ok("create", "-f", "-", stdin=json.dumps(self.pod_manifest("hostweb", True, backend.port)))
        self.kubelet_less_node("ext-node", self.node_ip, 1)
        ext = self.pod_manifest("extweb", port=backend.port)
        ext["spec"]["nodeName"] = "ext-node"
        self.ok("create", "-f", "-", stdin=json.dumps(ext))
        status = {"status": {"phase": "Running", "podIP": self.node_ip, "podIPs": [{"ip": self.node_ip}],
                             "conditions": [{"type": "Ready", "status": "True"}]}}
        wait_until("extweb status", 30, lambda: self.kubectl(
            "patch", "pod", "extweb", "--subresource=status", "--type=merge",
            "-p", json.dumps(status)).returncode == 0)
        svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "backend", "namespace": NS},
               "spec": {"ports": [{"name": "http", "port": 80, "targetPort": backend.port}]}}
        self.ok("create", "-f", "-", stdin=json.dumps(svc))
        slice_ = {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
            "metadata": {"name": "backend-gate", "namespace": NS,
                         "labels": {"kubernetes.io/service-name": "backend",
                                    "endpointslice.kubernetes.io/managed-by": "apiserver-node-proxy-gate"}},
            "addressType": "IPv4",
            "endpoints": [{"addresses": [self.node_ip], "conditions": {"ready": True},
                           "targetRef": {"kind": "Pod", "namespace": NS, "name": "extweb"}}],
            "ports": [{"name": "http", "port": backend.port, "protocol": "TCP"}],
        }
        self.ok("create", "-f", "-", stdin=json.dumps(slice_))
        for p in ("web", "hostweb"):
            wait_until(f"pod {p} Running", 60, lambda p=p: self.kubectl(
                "get", "pod", p, "-o", "jsonpath={.status.phase}").stdout == "Running")
        self.passed("workloads", "pods web + hostweb Running; extweb (kubelet-less node) + Service backend "
                                 "at the harness backend")

    def step_logs(self, kc: Path | None = None) -> None:
        out = self.ok("logs", "web", kubeconfig=kc)
        check(FAKE_LOG_LINE in out, f"kubectl logs web: {out!r}")
        out = self.ok("logs", "web", "-c", "app", "--timestamps", "--tail=1", kubeconfig=kc)
        check(re.match(r"\d{4}-\d\d-\d\dT", out) is not None and FAKE_LOG_LINE in out, f"--timestamps: {out!r}")
        r = self.kubectl("logs", "web", "--previous", kubeconfig=kc)
        check(r.returncode != 0 and "previous terminated container" in r.stderr, f"--previous: {r.stderr!r}")

    @staticmethod
    def remote_command_env(mode: str) -> dict[str, str]:
        return {"KUBECTL_REMOTE_COMMAND_WEBSOCKETS": "true" if mode == "websocket" else "false"}

    def step_exec(self, mode: str, kc: Path | None = None) -> None:
        env = self.remote_command_env(mode)
        r = self.kubectl("-v=7", "exec", "web", "--", "echo", f"probe-{mode}", env=env, kubeconfig=kc)
        check(r.returncode == 0 and r.stdout == f"probe-{mode}\n", f"exec ({mode}) probe: {r.returncode} {r.stdout!r}")
        problems = transport_problems(r.stderr, mode, "exec")
        check(not problems, f"exec transport ({mode}): {problems}")
        r = self.kubectl("exec", "web", "--", "sh", "-c", "echo out; echo err >&2; exit 3", env=env, kubeconfig=kc)
        check(r.returncode == 3, f"exec ({mode}) exit {r.returncode}, want 3: {r.stderr!r}")
        check(r.stdout == "out\n", f"exec ({mode}) stdout {r.stdout!r}")
        check(r.stderr.startswith("err\n"), f"exec ({mode}) stderr {r.stderr!r}")
        r = self.kubectl("exec", "-i", "web", "--", "cat", stdin="ping-stdin\n", env=env, kubeconfig=kc)
        check(r.returncode == 0 and r.stdout == "ping-stdin\n", f"exec -i cat ({mode}): {r.returncode} {r.stdout!r}")
        r = self.kubectl("exec", "web", "-c", "app", "--", "echo", "hello", env=env, kubeconfig=kc)
        check(r.returncode == 0 and r.stdout == "hello\n", f"exec echo ({mode}): {r.stdout!r}")

    def step_attach(self, mode: str, kc: Path | None = None) -> None:
        r = self.kubectl("-v=7", "attach", "-i", "web", "-c", "app", stdin="hello-attach\n",
                         env=self.remote_command_env(mode), kubeconfig=kc)
        check(r.returncode == 0 and "hello-attach" in r.stdout,
              f"attach -i ({mode}): {r.returncode} {r.stdout!r} {r.stderr[-600:]!r}")
        problems = transport_problems(r.stderr, mode, "attach")
        check(not problems, f"attach transport ({mode}): {problems}")

    def port_forward(self, mode: str, kc: Path | None = None,
                     verbose: bool = False) -> tuple[subprocess.Popen[str], int | None, str, list[str]]:
        """`kubectl port-forward pod/web :8080`; returns the process, the
        local port (None if it never forwarded), stdout so far and the live
        list of stderr lines (drained by a thread so `-v=7` cannot fill the
        pipe)."""
        env = {**os.environ, "HOME": str(self.work),
               "KUBECTL_PORT_FORWARD_WEBSOCKETS": "true" if mode == "websocket" else "false"}
        p = subprocess.Popen(
            [self.kubectl_bin, f"--kubeconfig={kc or self.kubeconfig}", f"--cache-dir={self.work / 'kcache'}",
             *(["-v=7"] if verbose else []), "port-forward", "pod/web", ":8080", "--address", "127.0.0.1"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True, env=env)
        self.children.append(p)
        lines: list[str] = []
        errs: list[str] = []
        found: list[int] = []

        def reader() -> None:
            for line in p.stdout or ():
                lines.append(line)
                port = forwarded_port(line)
                if port is not None:
                    found.append(port)

        def err_reader() -> None:
            for line in p.stderr or ():
                errs.append(line)

        threading.Thread(target=reader, daemon=True).start()
        threading.Thread(target=err_reader, daemon=True).start()
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not found and p.poll() is None:
            time.sleep(0.05)
        return p, (found[0] if found else None), "".join(lines), errs

    @staticmethod
    def finish(p: subprocess.Popen[str]) -> None:
        p.terminate()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        time.sleep(0.2)  # let the stderr reader drain the pipe

    def step_port_forward(self, mode: str, kc: Path | None = None) -> None:
        p, port, out, errs = self.port_forward(mode, kc, verbose=True)
        try:
            check(port is not None, f"port-forward ({mode}) did not forward: {out!r}")
            for _ in range(2):  # two connections over one session
                with socket.create_connection(("127.0.0.1", port or 0), timeout=10) as s:
                    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                    data = b""
                    s.settimeout(10)
                    while True:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                check(b"rustkube fake runtime: default/web port 8080" in data,
                      f"port-forward ({mode}) response {data!r}")
        finally:
            self.finish(p)
        problems = transport_problems("".join(errs), mode, "portforward")
        check(not problems, f"port-forward transport ({mode}): {problems}")

    def step_raw_proxies(self, kc: Path | None = None) -> None:
        backend = self.backend
        check(backend is not None, "backend not started")
        out = self.ok("get", "--raw", f"/api/v1/nodes/{NODE_NAME}/proxy/healthz", kubeconfig=kc)
        check(out.strip() == "ok", f"nodes/proxy/healthz: {out!r}")
        out = self.ok("get", "--raw", f"/api/v1/nodes/{NODE_NAME}/proxy/containerLogs/{NS}/web/app", kubeconfig=kc)
        check(FAKE_LOG_LINE in out, f"nodes/proxy/containerLogs: {out!r}")
        port = backend.port if backend else 0
        out = self.ok("get", "--raw", f"/api/v1/namespaces/{NS}/pods/extweb:{port}/proxy/hello?x=1", kubeconfig=kc)
        check(out == "gate-backend GET /hello?x=1\n", f"pods/proxy: {out!r}")
        hits = len(backend.hits) if backend else 0
        r = self.kubectl("get", "--raw", f"/api/v1/namespaces/{NS}/pods/hostweb:{port}/proxy/", kubeconfig=kc)
        check(r.returncode != 0 and "uses the host network" in r.stderr, f"pods/proxy to hostNetwork pod: {r.stderr!r}")
        check((len(backend.hits) if backend else 0) == hits, "pods/proxy to a hostNetwork pod reached the host")
        out = self.ok("get", "--raw", f"/api/v1/namespaces/{NS}/services/backend:80/proxy/svc/path", kubeconfig=kc)
        check(out == "gate-backend GET /svc/path\n", f"services/proxy: {out!r}")
        out = self.ok("get", "--raw", f"/api/v1/namespaces/{NS}/services/http:backend:http/proxy/", kubeconfig=kc)
        check(out == "gate-backend GET /\n", f"services/proxy (scheme:name:portname): {out!r}")

    def step_raw_upgrades(self) -> None:
        exec_path = f"/api/v1/namespaces/{NS}/pods/web/exec?command=echo&command=probe&stdout=true"
        for proto in ("v5.channel.k8s.io", "v4.channel.k8s.io"):
            code, rh, body, s = self.raw("GET", exec_path, self.ws_headers(proto))
            try:
                check(code == 101 and rh.get("sec-websocket-protocol") == proto,
                      f"WebSocket {proto} exec: {code} {rh} {body[:200]!r}")
                chans = self.ws_exec_collect(s)
                check(255 not in chans, f"WebSocket {proto} unexpected channel 255 frame: {chans}")
                check(chans.get(1) == b"probe\n", f"WebSocket {proto} stdout {chans}")
            finally:
                s.close()
        code, rh, body, s = self.raw("POST", exec_path, dict(self.SPDY_HEADERS))
        s.close()
        check(code == 101 and rh.get("upgrade", "").lower() == "spdy/3.1",
              f"SPDY/3.1 exec: {code} {rh} {body[:200]!r}")
        self.passed("raw-upgrades", "WebSocket v5 + v4 (stdout relayed) and SPDY/3.1 -> 101")

    def can_i(self, kc: Path, verb: str, resource: str) -> bool:
        # `can-i VERB pods/exec` would mean the pod *named* "exec".
        res, sub = resource.split("/", 1)
        r = self.kubectl("auth", "can-i", verb, res, f"--subresource={sub}", kubeconfig=kc)
        check(r.stdout.strip() in ("yes", "no"), f"can-i {verb} {resource}: {r.stdout!r} {r.stderr!r}")
        if r.stdout.strip() == "yes":
            return True
        raise GateFailure(f"can-i {verb} {resource}: {r.stdout.strip()} {r.stderr.strip()}")

    def step_rbac(self) -> None:
        self.ok("create", "serviceaccount", "limited")
        role = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "metadata": {"name": "np-gate-read"},
                "rules": [{"apiGroups": [""], "resources": ["pods", "services", "nodes"],
                           "verbs": ["get", "list"]}]}
        self.ok("create", "-f", "-", stdin=json.dumps(role))
        self.ok("create", "clusterrolebinding", "np-gate-read", "--clusterrole=np-gate-read",
                f"--serviceaccount={NS}:limited")
        token = self.ok("create", "token", "limited", "-n", NS).strip()
        kc = self.work / "limited.kubeconfig"
        kc.write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config",
            "clusters": [{"name": "c", "cluster": {"server": f"https://127.0.0.1:{self.api_port}",
                                                     "certificate-authority": str(self.work / "ca.crt")}}],
            "users": [{"name": "u", "user": {"token": token}}],
            "contexts": [{"name": "x", "context": {"cluster": "c", "user": "u", "namespace": NS}}],
            "current-context": "x",
        }))
        os.chmod(kc, 0o600)
        wait_until("limited SA can get pods", 20, lambda: self.kubectl("get", "pod", "web", kubeconfig=kc).returncode == 0)
        backend_hits = len(self.backend.hits) if self.backend else 0

        def forbidden(what: str, sub: str, r: subprocess.CompletedProcess[str]) -> None:
            text = r.stderr + r.stdout
            check(r.returncode != 0 and "forbidden" in text.lower() and sub in text,
                  f"{what} as limited SA: rc {r.returncode}, want Forbidden on {sub}: {text.strip()[:300]!r}")

        forbidden("logs", "pods/log", self.kubectl("logs", "web", kubeconfig=kc))
        for mode in MODES:
            env = self.remote_command_env(mode)
            forbidden(f"exec ({mode})", "pods/exec", self.kubectl("exec", "web", "--", "true", env=env, kubeconfig=kc))
            forbidden(f"attach ({mode})", "pods/attach",
                      self.kubectl("attach", "-i", "web", stdin="x\n", env=env, kubeconfig=kc))
        for mode in MODES:
            p, port, out, errs = self.port_forward(mode, kc)
            if port is not None:
                # kubectl opens the tunnel per connection: provoke it.
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                        s.settimeout(5)
                        got = s.recv(4096)
                    check(b"rustkube fake runtime" not in got, f"port-forward ({mode}) relayed while forbidden")
                except OSError:
                    pass
            self.finish(p)
            err = "".join(errs)
            check("forbidden" in err.lower() and "pods/portforward" in err,
                  f"port-forward ({mode}) as limited SA: {out!r} {err!r}")
        for path, sub in ((f"/api/v1/nodes/{NODE_NAME}/proxy/healthz", "nodes/proxy"),
                          (f"/api/v1/namespaces/{NS}/pods/extweb:{self.backend.port if self.backend else 0}/proxy/",
                           "pods/proxy"),
                          (f"/api/v1/namespaces/{NS}/services/backend:80/proxy/", "services/proxy")):
            forbidden(f"get --raw {path}", sub, self.kubectl("get", "--raw", path, kubeconfig=kc))
        # Raw upgrades: a 403 status line, never 101.
        exec_path = f"/api/v1/namespaces/{NS}/pods/web/exec?command=true&stdout=true"
        for what, method, path, hdrs in (
            ("ws exec", "GET", exec_path, self.ws_headers("v5.channel.k8s.io")),
            ("spdy exec", "POST", exec_path, dict(self.SPDY_HEADERS)),
            ("ws attach", "GET", f"/api/v1/namespaces/{NS}/pods/web/attach?stdout=true",
             self.ws_headers("v5.channel.k8s.io")),
            ("spdy portforward", "POST", f"/api/v1/namespaces/{NS}/pods/web/portforward",
             {**self.SPDY_HEADERS, "X-Stream-Protocol-Version": "portforward.k8s.io"}),
            ("ws portforward", "GET", f"/api/v1/namespaces/{NS}/pods/web/portforward?ports=8080",
             self.ws_headers("v4.channel.k8s.io")),
        ):
            code, _, body, s = self.raw(method, path, hdrs, token=token)
            s.close()
            check(code == 403, f"raw {what} as limited SA: {code} {body[:200]!r}")
        check((len(self.backend.hits) if self.backend else 0) == backend_hits,
              "a forbidden proxy request reached the backend")
        self.passed("rbac-forbidden", "limited SA token -> 403 on every connect subresource before "
                                      "upgrade/dial (kubectl WS+SPDY, raw upgrades; no backend hit)")

        # `get pods/exec` alone does not allow exec: upgrades need `create`.
        role["metadata"]["name"] = "np-gate-exec-get"
        role["rules"] = [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["get"]}]
        self.ok("create", "-f", "-", stdin=json.dumps(role))
        self.ok("create", "clusterrolebinding", "np-gate-exec-get", "--clusterrole=np-gate-exec-get",
                f"--serviceaccount={NS}:limited")
        wait_until("get pods/exec granted", 20, lambda: self.can_i(kc, "get", "pods/exec"))
        r = self.kubectl("exec", "web", "--", "true", kubeconfig=kc)
        check(r.returncode != 0 and 'cannot create resource "pods/exec"' in r.stderr,
              f"exec with only get pods/exec: {r.returncode} {r.stderr!r}")
        self.passed("rbac-get-exec-only", '"get pods/exec" alone -> exec Forbidden (cannot create pods/exec)')

        role["metadata"]["name"] = "np-gate-connect"
        role["rules"] = [
            {"apiGroups": [""], "resources": ["pods/log"], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["pods/exec", "pods/attach", "pods/portforward"],
             "verbs": ["get", "create"]},
            {"apiGroups": [""], "resources": ["pods/proxy", "services/proxy", "nodes/proxy"],
             "verbs": ["get", "create", "update", "patch", "delete"]},
        ]
        self.ok("create", "-f", "-", stdin=json.dumps(role))
        self.ok("create", "clusterrolebinding", "np-gate-connect", "--clusterrole=np-gate-connect",
                f"--serviceaccount={NS}:limited")
        wait_until("connect subresources granted", 20, lambda: self.can_i(kc, "create", "pods/portforward"))
        self.step_logs(kc)
        for mode in MODES:
            self.step_exec(mode, kc)
            self.step_attach(mode, kc)
            self.step_port_forward(mode, kc)
        self.step_raw_proxies(kc)
        self.passed("rbac-granted", "after granting the subresources the same SA succeeds on all of them")

    def run(self, guard: SignalGuard | None = None) -> None:
        try:
            self.start_server()
            self.step_discovery_and_node()
            self.step_kubelet_tls()
            self.step_rogue_kubelets()
            self.step_workloads()
            self.step_https_backend()
            self.step_logs()
            self.passed("logs", "kubectl logs (+ --timestamps, --previous error)")
            for mode in MODES:
                self.step_exec(mode)
                self.passed(f"exec-{mode}", f"kubectl exec over {mode} only (-v=7 upgrade log): "
                                            "stdout/stderr/stdin/exit code 3")
                self.step_attach(mode)
                self.passed(f"attach-{mode}", f"kubectl attach -i over {mode} only")
                self.step_port_forward(mode)
                self.passed(f"port-forward-{mode}", f"kubectl port-forward over {mode} only (2 connections)")
            self.step_raw_proxies()
            self.passed("raw-proxies", "kubectl get --raw nodes/proxy, pods/proxy, services/proxy "
                                       "(hostNetwork pod refused)")
            self.step_raw_upgrades()
            self.step_rbac()
            self.stop_server()
        except BaseException:
            tail = self.server_log.read_text(errors="replace")[-4000:] if self.server_log.exists() else ""
            log(f"server log tail:\n{tail}")
            raise
        finally:
            shielded(guard, self.cleanup)


# ------------------------------------------------------------------- self-test


class SelfTest(unittest.TestCase):
    def test_discovery_problems(self) -> None:
        good = {"resources": [{"name": n, "verbs": sorted(v)} for n, v in EXPECTED_SUBRESOURCES.items()]
                + [{"name": "pods", "verbs": ["get"]}]}
        self.assertEqual(discovery_problems(good), [])
        bad = {"resources": [r for r in good["resources"] if r["name"] != "pods/exec"]}
        bad["resources"][0] = {"name": "pods/log", "verbs": ["get", "list"]}
        self.assertEqual(sorted(discovery_problems(bad)),
                         ["pods/exec missing", "pods/log verbs ['get', 'list'] != ['get']"])

    def test_parse_head(self) -> None:
        code, h = parse_head(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                             b"Sec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n")
        self.assertEqual(code, 101)
        self.assertEqual(h["sec-websocket-protocol"], "v5.channel.k8s.io")
        with self.assertRaises(GateFailure):
            parse_head(b"garbage\r\n\r\n")

    def test_forwarded_port(self) -> None:
        self.assertEqual(forwarded_port("Forwarding from 127.0.0.1:41234 -> 8080\n"), 41234)
        self.assertIsNone(forwarded_port("Forwarding from [::1]:41234 -> 8080"))

    def test_kubeconfig_credentials(self) -> None:
        text = ("clusters:\n- cluster:\n    certificate-authority-data: Q0E=\n    server: https://127.0.0.1:6443\n"
                "users:\n- user:\n    client-certificate-data: Q0VSVA==\n    client-key-data: \"S0VZ\"\n")
        c = kubeconfig_credentials(text)
        self.assertEqual(c["server"], "https://127.0.0.1:6443")
        self.assertEqual(base64.b64decode(c["client-key-data"]), b"KEY")

    def test_ws_frames(self) -> None:
        frame = ws_frame(2, b"\x00abc")
        self.assertEqual(frame[0], 0x82)
        self.assertEqual(frame[1], 0x80 | 4)
        mask = frame[2:6]
        self.assertEqual(bytes(b ^ mask[i % 4] for i, b in enumerate(frame[6:])), b"\x00abc")
        big = b"x" * 300
        buf = bytearray(b"\x82\x04\x01out" + b"\x82\x7e" + struct.pack("!H", 301) + b"\x02" + big + b"\x88")
        frames = ws_read_frames(buf)
        self.assertEqual(frames, [(2, b"\x01out"), (2, b"\x02" + big)])
        self.assertEqual(bytes(buf), b"\x88")

    def test_check_survives_optimize(self) -> None:
        with self.assertRaises(GateFailure):
            check(False, "boom")

    def test_wait_until(self) -> None:
        n = iter(range(10))
        self.assertEqual(wait_until("x", 5, lambda: next(n) >= 2 and "done", 0.0), "done")
        with self.assertRaises(GateFailure):
            wait_until("never", 0.2, lambda: False, 0.05)

    def test_verdict_requires_every_check_once(self) -> None:
        self.assertEqual(verdict_problems(list(EXPECTED_CHECKS)), [])
        short = [c for c in EXPECTED_CHECKS if c not in ("sigterm-exit-0", "port-forward-spdy")]
        self.assertEqual(verdict_problems(short), ["check port-forward-spdy missing", "check sigterm-exit-0 missing"])
        self.assertEqual(verdict_problems([]), [f"check {c} missing" for c in EXPECTED_CHECKS])
        self.assertEqual(verdict_problems([*EXPECTED_CHECKS, "logs", "bogus"]),
                         ["check logs recorded 2 times", "unexpected check bogus"])

    REJECTED = {"accepted": 1, "handshakes_failed": 1, "handshakes_ok": 0, "requests": 0, "app_bytes": 0}
    BAD_GATEWAY = ("Error from server (BadGateway): error dialing backend: "
                   "invalid peer certificate: UnknownIssuer\n")

    def test_tls_rejection_verdict(self) -> None:
        self.assertEqual(tls_rejection_problems(1, self.BAD_GATEWAY, self.REJECTED), [])
        # The old gate's blind spot: an unrelated NotFound, no TLS attempt.
        not_found = 'Error from server (NotFound): pods "rogue-pod" not found\n'
        zero = dict.fromkeys(self.REJECTED, 0)
        self.assertEqual(tls_rejection_problems(1, not_found, zero), [
            "no `(BadGateway): error dialing backend` in stderr",
            "no certificate / TLS verification error in stderr",
            "stderr reports NotFound",
            "backend accepted no TCP connection",
            "backend saw no failed TLS handshake",
        ])
        # Right error text, but no connection reached the listener.
        self.assertIn("backend accepted no TCP connection", tls_rejection_problems(1, self.BAD_GATEWAY, zero))
        # Accepted but closed without a handshake attempt counts as no rejection.
        self.assertEqual(tls_rejection_problems(1, self.BAD_GATEWAY, {**self.REJECTED, "handshakes_failed": 0}),
                         ["backend saw no failed TLS handshake"])
        leaked = {**self.REJECTED, "handshakes_ok": 1, "requests": 1, "app_bytes": 80}
        self.assertEqual(tls_rejection_problems(0, "rogue", leaked), [
            "kubectl succeeded",
            "no `(BadGateway): error dialing backend` in stderr",
            "no certificate / TLS verification error in stderr",
            "1 TLS handshakes completed",
            "backend received 1 requests / 80 application bytes",
        ])
        wrong_name = ("Error from server (BadGateway): error dialing backend: invalid peer certificate: "
                      "NotValidForNameContext { expected: IpAddress(127.0.0.1) }")
        self.assertEqual(tls_rejection_problems(1, wrong_name, self.REJECTED), [])

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_tls_listener_counts_rejected_and_completed_handshakes(self) -> None:
        with WorkDir(None) as work:
            ca = make_cert(work, "test-ca", is_ca=True)
            cases = (("self-signed", make_cert(work, "self", "IP:127.0.0.1"), None),
                     ("wrong-san", make_cert(work, "wrong", "IP:10.9.9.9", ca=ca), ca[0]))
            for name, cert, trust in cases:
                listener = TlsListener("127.0.0.1", *cert, b"rogue")
                try:
                    ctx = ssl.create_default_context(cafile=str(trust) if trust else None)
                    with socket.create_connection(("127.0.0.1", listener.port), timeout=5) as raw:
                        with self.assertRaises(ssl.SSLCertVerificationError, msg=name):
                            ctx.wrap_socket(raw, server_hostname="127.0.0.1")
                    stats = wait_until(name, 5, lambda listener=listener: (
                        listener.stats() if listener.handshakes_failed else None), 0.02)
                    self.assertEqual(stats, self.REJECTED, name)
                finally:
                    listener.close()
            good = TlsListener("127.0.0.1", *make_cert(work, "good", "IP:127.0.0.1", ca=ca), b"hello")
            try:
                ctx = ssl.create_default_context(cafile=str(ca[0]))
                with socket.create_connection(("127.0.0.1", good.port), timeout=5) as raw:
                    with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                        tls.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                        data = b""
                        while chunk := tls.recv(4096):
                            data += chunk
                self.assertTrue(data.endswith(b"\r\n\r\nhello"), data)
                self.assertEqual({k: good.stats()[k] for k in ("accepted", "handshakes_failed", "handshakes_ok",
                                                               "requests")},
                                 {"accepted": 1, "handshakes_failed": 0, "handshakes_ok": 1, "requests": 1})
            finally:
                good.close()

    WS_EXEC = (
        'I1205 round_trippers.go:527] "Request" verb="GET" url="https://h/api/v1/namespaces/default/pods/web" '
        'headers=<\n\tAccept: application/json, */*\n >\n'
        'I1205 round_trippers.go:632] "Response" status="200 OK" milliseconds=0\n'
        'I1205 round_trippers.go:527] "Request" verb="GET" url="https://h/api/v1/namespaces/default/pods/web/exec'
        '?command=true&stdout=true" headers=<\n\tAuthorization: Bearer <masked>\n'
        '\tSec-Websocket-Protocol: v5.channel.k8s.io\n\tUser-Agent: kubectl/v1.37.3\n >\n'
        'I1205 round_trippers.go:632] "Response" status="101 Switching Protocols" milliseconds=41\n')
    SPDY_EXEC = (
        'I1205 round_trippers.go:527] "Request" verb="POST" url="https://h/api/v1/namespaces/default/pods/web/exec'
        '?command=true&stdout=true" headers=<\n\tAuthorization: Bearer <masked>\n'
        '\tX-Stream-Protocol-Version: v5.channel.k8s.io\n\tX-Stream-Protocol-Version: channel.k8s.io\n >\n'
        'I1205 round_trippers.go:632] "Response" status="101 Switching Protocols" milliseconds=2\n')

    def test_transport_verdict(self) -> None:
        self.assertEqual(upgrade_requests(self.WS_EXEC, "exec"), [("GET", "websocket", "101 Switching Protocols")])
        self.assertEqual(transport_problems(self.WS_EXEC, "websocket", "exec"), [])
        self.assertEqual(transport_problems(self.SPDY_EXEC, "spdy", "exec"), [])
        # A WebSocket that failed and silently fell back to SPDY.
        fallback = (self.WS_EXEC.replace("101 Switching Protocols", "400 Bad Request")
                    + 'I1205 fallback.go:56] "RemoteCommand fallback" err="unable to upgrade"\n' + self.SPDY_EXEC)
        problems = transport_problems(fallback, "websocket", "exec")
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("want exactly one GET websocket upgrade", problems[0])
        self.assertEqual(problems[1], "exec logged a transport fallback")
        self.assertNotEqual(transport_problems(fallback, "spdy", "exec"), [])
        self.assertNotEqual(transport_problems(self.SPDY_EXEC, "websocket", "exec"), [])
        self.assertNotEqual(transport_problems(self.WS_EXEC, "spdy", "exec"), [])
        self.assertEqual(transport_problems(self.WS_EXEC.replace("101 Switching Protocols", ""), "websocket", "exec"),
                         ["exec websocket upgrade answered '', want 101"])
        # No log at all (e.g. -v=7 missing) is not proof of anything.
        self.assertNotEqual(transport_problems("", "websocket", "exec"), [])
        pf = self.WS_EXEC.replace("/exec?command=true&stdout=true", "/portforward").replace(
            "v5.channel.k8s.io", "SPDY/3.1+portforward.k8s.io")
        self.assertEqual(transport_problems(pf, "websocket", "portforward"), [])
        self.assertNotEqual(transport_problems(pf + "I1206 fallback_dialer.go:86] fallback to secondary dialer "
                                                    "from primary dialer err: x\n", "websocket", "portforward"), [])
        self.assertNotEqual(transport_problems(pf, "websocket", "exec"), [])

    @staticmethod
    def child(code: str) -> subprocess.Popen[str]:
        return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)

    def test_stop_process_requires_a_running_clean_exit(self) -> None:
        early = self.child("import sys; sys.exit(17)")
        early.wait(timeout=10)
        with self.assertRaises(GateFailure) as e:
            stop_process(early, "server")
        self.assertIn("already exited with status 17", str(e.exception))
        handler = ("import signal, sys, time\n"
                   "signal.signal(signal.SIGTERM, lambda *_: sys.exit({rc}))\n"
                   "print('ready', flush=True)\ntime.sleep(60)\n")
        clean = self.child(handler.format(rc=0))
        self.assertEqual(clean.stdout.readline() if clean.stdout else "", "ready\n")
        stop_process(clean, "server", timeout=10)
        dirty = self.child(handler.format(rc=3))
        self.assertEqual(dirty.stdout.readline() if dirty.stdout else "", "ready\n")
        with self.assertRaises(GateFailure) as e:
            stop_process(dirty, "server", timeout=10)
        self.assertIn("exited 3 on SIGTERM", str(e.exception))
        for c in (early, clean, dirty):
            if c.stdout:
                c.stdout.close()

    def test_default_work_dir_is_removed(self) -> None:
        with WorkDir(None) as work:
            (work / "data" / "pki").mkdir(parents=True)
            (work / "data" / "pki" / "ca.key").write_text("k")
            os.chmod(work / "data" / "pki" / "ca.key", 0o600)
        self.assertFalse(work.exists())
        with self.assertRaises(GateFailure):
            with WorkDir(None) as work:
                (work / "server.log").write_text("x")
                raise GateFailure("boom")
        self.assertFalse(work.exists())
        keep = Path(tempfile.mkdtemp(prefix="rk-np-gate-selftest-"))
        try:
            with WorkDir(str(keep / "w")) as work:
                (work / "f").write_text("x")
            self.assertTrue((keep / "w" / "f").exists())
        finally:
            shutil.rmtree(keep)

    def test_work_dir_removal_failure_is_fatal(self) -> None:
        created: Path | None = None
        try:
            with self.assertRaises(GateFailure) as ctx:
                with mock.patch.object(shutil, "rmtree", side_effect=PermissionError("denied")):
                    with WorkDir(None) as work:
                        created = work
                        (work / "admin.key").write_text("secret")
            self.assertIn("could not remove owned work dir", str(ctx.exception))
        finally:
            if created is not None and created.exists():
                shutil.rmtree(created)

    @staticmethod
    def pid_alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        return True

    @staticmethod
    def fake_tools(helper_dir: Path, ready_file: Path) -> tuple[Path, Path]:
        """A fake kubectl (answers `version`) and a fake server that writes a
        secret into the work dir, starts a grandchild in its session, records
        both pids in `ready_file`, then sleeps."""
        fake_kubectl = helper_dir / "fake-kubectl.py"
        fake_server = helper_dir / "fake-server.py"
        fake_kubectl.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "if 'version' in sys.argv:\n"
            f"    print(json.dumps({{'clientVersion': {{'gitVersion': {KUBECTL_VERSION!r}}}}}))\n"
            "    sys.exit(0)\n"
            "sys.exit(1)\n"
        )
        fake_server.write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, subprocess, sys, time\n"
            "args = sys.argv[1:]\n"
            "data_dir = pathlib.Path(args[args.index('--data-dir') + 1])\n"
            "work_dir = data_dir.parent\n"
            "(work_dir / 'dummy.key').write_text('secret')\n"
            "grandchild = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            f"pathlib.Path({str(ready_file)!r}).write_text(json.dumps({{\n"
            "    'server_pid': os.getpid(),\n"
            "    'grandchild_pid': grandchild.pid,\n"
            "    'work_dir': str(work_dir),\n"
            "}))\n"
            "time.sleep(60)\n"
        )
        os.chmod(fake_kubectl, 0o700)
        os.chmod(fake_server, 0o700)
        return fake_kubectl, fake_server

    def test_signal_guard_defers_and_raises_once(self) -> None:
        g = SignalGuard()
        with self.assertRaises(GateInterrupted) as ctx:
            g.handle(signal.SIGTERM, None)
        self.assertEqual(ctx.exception.signum, signal.SIGTERM)
        g.handle(signal.SIGINT, None)  # recorded only: never a second raise
        self.assertEqual(g.received, signal.SIGTERM)

        g = SignalGuard()
        steps: list[str] = []
        with self.assertRaises(GateInterrupted):
            with g.deferred():
                with g.deferred():
                    g.handle(signal.SIGINT, None)
                    steps.append("inner teardown finished")
                steps.append("outer teardown finished")
        self.assertEqual(steps, ["inner teardown finished", "outer teardown finished"])
        self.assertEqual(g.received, signal.SIGINT)

        # `shielded` reruns a step whose shield was not up yet and swallows the
        # interruption raised when the shield comes down after it completed.
        g = SignalGuard()
        runs: list[int] = []

        def step() -> str:
            runs.append(1)
            if len(runs) == 1:
                g.handle(signal.SIGTERM, None)
            return "done"

        self.assertEqual(shielded(g, step), "done")
        self.assertEqual(len(runs), 1)
        self.assertEqual(g.received, signal.SIGTERM)
        g = SignalGuard()
        attempts: list[int] = []

        def early() -> str:
            # The interruption that landed just before the shield went up.
            attempts.append(1)
            if len(attempts) == 1:
                raise GateInterrupted(signal.SIGTERM)
            return "ok"

        self.assertEqual(shielded(g, early), "ok")
        self.assertEqual(len(attempts), 2)
        self.assertEqual(g.received, signal.SIGTERM)
        self.assertEqual(g.depth, 0)

    def test_sigterm_inside_cleanup_after_a_failure_still_tears_down(self) -> None:
        """R3 P1-6: a SIGTERM delivered while teardown is already running
        (here: right before the server's process group is killed, after a
        gate failure) neither skips the killpg nor the owned work dir removal,
        and turns the run into `128 + SIGTERM`."""
        helper_dir = Path(tempfile.mkdtemp(prefix="rk-np-gate-cleanup-sig-"))
        ready_file = helper_dir / "ready.json"
        fake_kubectl, fake_server = self.fake_tools(helper_dir, ready_file)
        real_wait_until = wait_until
        real_killpg = os.killpg
        killpg_calls: list[tuple[int, int]] = []
        info: dict[str, Any] = {}

        def fail_once_started(desc: str, timeout: float, fn: Callable[[], Any], interval: float = 0.25) -> Any:
            info.update(real_wait_until(
                "fake server start", 15,
                lambda: json.loads(ready_file.read_text()) if ready_file.exists() else None, 0.05))
            raise GateFailure(f"simulated failure while waiting for {desc}")

        def killpg_after_sigterm(pgid: int, sig: int) -> None:
            killpg_calls.append((pgid, sig))
            os.kill(os.getpid(), signal.SIGTERM)  # lands inside teardown
            real_killpg(pgid, sig)

        out = io.StringIO()
        try:
            with mock.patch(f"{__name__}.wait_until", fail_once_started), \
                    mock.patch.object(os, "killpg", killpg_after_sigterm), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                rc = main(["--server-bin", str(fake_server), "--kubectl", str(fake_kubectl),
                           "--node-ip", "127.0.0.1"])
            self.assertEqual(rc, 128 + signal.SIGTERM, out.getvalue())
            self.assertIn("interrupted by SIGTERM", out.getvalue())
            self.assertEqual([sig for _, sig in killpg_calls], [signal.SIGKILL])
            self.assertEqual(killpg_calls[0][0], info["server_pid"])
            self.assertFalse(self.pid_alive(info["server_pid"]), "server not reaped")
            wait_until("grandchild dead", 5, lambda: not self.pid_alive(info["grandchild_pid"]), 0.05)
            self.assertFalse(Path(info["work_dir"]).exists(), f"owned work dir leaked: {info['work_dir']}")
        finally:
            for key in ("server_pid", "grandchild_pid"):
                pid = info.get(key)
                if pid is not None and self.pid_alive(pid):
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(pid, signal.SIGKILL)
            if "work_dir" in info and Path(info["work_dir"]).exists():
                shutil.rmtree(info["work_dir"], ignore_errors=True)
            shutil.rmtree(helper_dir, ignore_errors=True)

    def test_sigterm_cancels_gate_and_cleans_up_server_and_workdir(self) -> None:
        pid_alive = self.pid_alive
        helper_dir = Path(tempfile.mkdtemp(prefix="rk-np-gate-sigterm-"))
        ready_file = helper_dir / "ready.json"
        fake_kubectl, fake_server = self.fake_tools(helper_dir, ready_file)
        proc: subprocess.Popen[str] | None = None
        server_pid: int | None = None
        grandchild_pid: int | None = None
        work_dir: Path | None = None
        try:
            proc = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve()),
                 "--server-bin", str(fake_server),
                 "--kubectl", str(fake_kubectl),
                 "--node-ip", "127.0.0.1"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            info = wait_until(
                "fake server start",
                15,
                lambda: json.loads(ready_file.read_text()) if ready_file.exists() else None,
                0.05,
            )
            server_pid = int(info["server_pid"])
            grandchild_pid = int(info["grandchild_pid"])
            work_dir = Path(info["work_dir"])
            self.assertTrue(pid_alive(server_pid))
            self.assertTrue(pid_alive(grandchild_pid))
            self.assertTrue(work_dir.exists())

            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=15)
            self.assertEqual(rc, 128 + signal.SIGTERM)
            # Server process group and owned temp directory must both be gone.
            wait_until("server dead", 5, lambda: not pid_alive(server_pid), 0.05)
            wait_until("grandchild dead", 5, lambda: not pid_alive(grandchild_pid), 0.05)
            self.assertFalse(work_dir.exists(), f"owned work dir leaked: {work_dir}")
        finally:
            if proc is not None:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
            for pid in (server_pid, grandchild_pid):
                if pid is not None and pid_alive(pid):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            if work_dir is not None and work_dir.exists():
                shutil.rmtree(work_dir, ignore_errors=True)
            shutil.rmtree(helper_dir, ignore_errors=True)


class GateRun:
    """One gate run: `execute` does the work (and may be interrupted once);
    `finish` is teardown + report, always run with signals deferred."""

    def __init__(self, args: argparse.Namespace, guard: SignalGuard) -> None:
        self.args = args
        self.guard = guard
        self.work: WorkDir | None = None
        self.gate: Gate | None = None
        self.error: BaseException | None = None
        self.result: int | None = None

    def execute(self) -> None:
        try:
            with self.guard.deferred():
                # Never leak a freshly created temp dir to a signal landing
                # between its creation and `self.work` being set.
                self.work = WorkDir(self.args.work_dir)
                path = self.work.enter()
            self.gate = Gate(self.args, path)
            self.gate.run(self.guard)
        except GateInterrupted:
            raise
        except (GateFailure, subprocess.CalledProcessError, OSError) as e:
            self.error = e
        except Exception as e:  # noqa: BLE001 -- still tear down, then report
            log("unexpected error:\n" + "".join(traceback.format_exception(e)))
            self.error = e

    def finish(self, started: float) -> int:
        if self.result is not None:
            return self.result
        removal: GateFailure | None = None
        if self.gate is not None:
            self.gate.cleanup()
        if self.work is not None:
            try:
                self.work.remove()
            except GateFailure as e:
                removal = e
        done = len(self.gate.checks) if self.gate is not None else 0
        extra = f"; {removal}" if removal is not None and self.error is not None else ""
        if self.guard.received is not None:
            why = GateInterrupted(self.guard.received)
            print(f"apiserver-node-proxy gate: FAIL after {done} checks: {why}{extra}")
            self.result = 128 + self.guard.received
        elif self.error is not None or removal is not None:
            print(f"apiserver-node-proxy gate: FAIL after {done} checks: {self.error or removal}{extra}")
            self.result = 1
        elif self.gate is None:
            print("apiserver-node-proxy gate: FAIL, gate never initialized")
            self.result = 1
        elif problems := verdict_problems(self.gate.checks):
            print(f"apiserver-node-proxy gate: FAIL, incomplete run: {problems}")
            self.result = 1
        else:
            gate = self.gate
            print(json.dumps({"kubectl": KUBECTL_VERSION, "node_ip": gate.node_ip, "checks": gate.details},
                             indent=1))
            print(f"apiserver-node-proxy gate: PASS ({len(gate.checks)} checks, "
                  f"{time.monotonic() - started:.1f}s)")
            self.result = 0
        sys.stdout.flush()
        return self.result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server-bin", help="release rustkube-server-single binary")
    ap.add_argument("--kubectl", help=f"kubectl {KUBECTL_VERSION} (default: the pinned skew-harness download)")
    ap.add_argument("--node-ip", help="node IP (default: this host's routable IPv4 address)")
    ap.add_argument("--work-dir", help="work directory (default: a fresh temp dir)")
    ap.add_argument("--self-test", action="store_true", help="run the offline unit tests and exit")
    args = ap.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
        ok = unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()
        print(f"apiserver-node-proxy self-test: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    if not args.server_bin:
        ap.error("--server-bin is required")
    started = time.monotonic()
    guard = SignalGuard()
    run = GateRun(args, guard)
    with install_signal_handlers(guard):
        # The one interruption may land anywhere -- in the gate, at the edge
        # of a teardown shield, or just before `finish` -- and is caught here;
        # `finish` (idempotent, signals deferred) always runs to completion
        # and applies the recorded signal to the report and exit status.
        pending = True
        while True:
            try:
                if pending:
                    pending = False
                    run.execute()
                return shielded(guard, lambda: run.finish(started))
            except GateInterrupted as e:
                guard.note(e.signum)


if __name__ == "__main__":
    sys.exit(main())
