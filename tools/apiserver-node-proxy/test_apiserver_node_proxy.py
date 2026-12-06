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
    only), refuses anonymous clients, and the API server refuses a rogue
    self-signed "kubelet" (no request byte reaches it).
  * `kubectl logs` (+ `--previous` error), `kubectl exec` over WebSocket (the
    default, no SPDY fallback) and SPDY/3.1
    (`KUBECTL_REMOTE_COMMAND_WEBSOCKETS=false`) with stdout / stderr / stdin /
    exit codes, `kubectl attach -i` over both, `kubectl port-forward` over
    WebSocket and SPDY (`KUBECTL_PORT_FORWARD_WEBSOCKETS=false`), raw
    WebSocket v5 / v4 and SPDY/3.1 handshakes.
  * `kubectl get --raw` through `nodes/<n>/proxy`, `pods/<p>:<port>/proxy`
    and `services/<s>:<port>/proxy` (pod / service backends are an HTTP
    server of this harness on the node address).
  * RBAC on the exact subresource verb before any upgrade or dial: a
    ServiceAccount token with only get/list on pods, services and nodes gets
    `403` on every subresource (kubectl and raw WebSocket / SPDY upgrades;
    no backend request); `get pods/exec` alone still cannot exec (`create`
    is required); after granting the subresources everything succeeds.
  * clean SIGTERM shutdown (exit 0).

Verdicts never rely on Python `assert` (the gate is also run with
`PYTHONOPTIMIZE=1`). `--self-test` runs the offline unit tests.
"""

from __future__ import annotations

import argparse
import base64
import http.server
import json
import os
import re
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable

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


class GateFailure(Exception):
    pass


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


class RogueKubelet:
    """A TLS "kubelet" with a self-signed certificate (`openssl`)."""

    def __init__(self, work: Path) -> None:
        cert, key = work / "rogue.crt", work / "rogue.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-days", "1", "-subj", "/CN=system:node:rogue-node",
             "-addext", "subjectAltName=IP:127.0.0.1,DNS:rogue-node",
             "-addext", "basicConstraints=critical,CA:FALSE",
             "-addext", "extendedKeyUsage=serverAuth",
             "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True, timeout=30,
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.handshakes_ok = 0
        self.requests = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]

        def serve() -> None:
            while True:
                try:
                    conn, _ = self.sock.accept()
                except OSError:
                    return
                try:
                    conn.settimeout(5)
                    tls = ctx.wrap_socket(conn, server_side=True)
                    self.handshakes_ok += 1
                    if tls.recv(4096):
                        self.requests += 1
                        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nrogue")
                    tls.close()
                except (OSError, ssl.SSLError):
                    conn.close()

        threading.Thread(target=serve, daemon=True).start()

    def close(self) -> None:
        self.sock.close()


# ------------------------------------------------------------------ the gate


class Gate:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.work = Path(args.work_dir) if args.work_dir else Path(tempfile.mkdtemp(prefix="rk-np-gate-"))
        self.work.mkdir(parents=True, exist_ok=True)
        self.node_ip = args.node_ip or detect_host_ipv4()
        self.api_port = free_port()
        self.kubectl_bin = self.resolve_kubectl()
        self.kubeconfig = self.work / "admin.kubeconfig"
        self.server: subprocess.Popen[bytes] | None = None
        self.server_log = self.work / "server.log"
        self.checks: list[str] = []
        self.children: list[subprocess.Popen[str]] = []
        self.backend: Backend | None = None
        self.rogue: RogueKubelet | None = None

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

    def passed(self, name: str) -> None:
        self.checks.append(name)
        log(f"PASS {name}")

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
        cmd = [self.args.server_bin, "server", "--single-node", "--fake-runtime", "--ephemeral",
               "--data-dir", str(self.work / "data"), "--bind-addr", f"127.0.0.1:{self.api_port}",
               "--no-metrics", "--no-proxy", "--node-name", NODE_NAME, "--node-ip", self.node_ip,
               "--kubeconfig", str(self.kubeconfig)]
        log(f"starting {' '.join(cmd)}")
        self.server = subprocess.Popen(cmd, stdout=self.server_log.open("wb"), stderr=subprocess.STDOUT,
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
        self.passed("server started; Node Ready")

    def stop_server(self) -> None:
        if self.server is None or self.server.poll() is not None:
            return
        self.server.send_signal(signal.SIGTERM)
        try:
            rc = self.server.wait(timeout=60)
        except subprocess.TimeoutExpired:
            os.killpg(self.server.pid, signal.SIGKILL)
            raise GateFailure("server did not exit within 60s of SIGTERM") from None
        check(rc == 0, f"server exited {rc} on SIGTERM")
        self.passed("SIGTERM: server exit 0")

    def cleanup(self) -> None:
        for p in self.children:
            if p.poll() is None:
                p.kill()
                p.wait()
        if self.server is not None and self.server.poll() is None:
            os.killpg(self.server.pid, signal.SIGKILL)
            self.server.wait()
        for x in (self.backend, self.rogue):
            if x is not None:
                x.close()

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
        self.passed("discovery: 7 connect subresources with upstream verbs")
        node = json.loads(self.ok("get", "node", NODE_NAME, "-o", "json"))
        self.kubelet_port = node["status"]["daemonEndpoints"]["kubeletEndpoint"]["Port"]
        check(isinstance(self.kubelet_port, int) and self.kubelet_port > 0,
              f"kubeletEndpoint.Port = {self.kubelet_port!r}")
        addrs = {(a["type"], a["address"]) for a in node["status"].get("addresses", [])}
        check(("InternalIP", self.node_ip) in addrs, f"Node addresses {addrs} lack InternalIP {self.node_ip}")
        self.passed(f"Node status: InternalIP {self.node_ip}, kubeletEndpoint.Port {self.kubelet_port}")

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
        self.passed(f"kubelet TLS: cluster-CA-signed serving cert (issuer {issuer.get('commonName')}), "
                    "IP SAN verified, anonymous 401")

    def step_rogue_kubelet(self) -> None:
        self.rogue = RogueKubelet(self.work)
        node = {"apiVersion": "v1", "kind": "Node", "metadata": {"name": "rogue-node"}}
        self.ok("create", "-f", "-", stdin=json.dumps(node))
        status = {"status": {"addresses": [{"type": "InternalIP", "address": "127.0.0.1"}],
                             "daemonEndpoints": {"kubeletEndpoint": {"Port": self.rogue.port}}}}
        wait_until("rogue Node status", 30, lambda: self.kubectl(
            "patch", "node", "rogue-node", "--subresource=status", "--type=merge",
            "-p", json.dumps(status)).returncode == 0)
        pod = self.pod_manifest("rogue-pod")
        pod["spec"]["nodeName"] = "rogue-node"
        self.ok("create", "-f", "-", stdin=json.dumps(pod))
        r = self.kubectl("logs", "rogue-pod")
        check(r.returncode != 0, f"logs via rogue kubelet succeeded: {r.stdout!r}")
        check(self.rogue.handshakes_ok == 0 and self.rogue.requests == 0,
              f"rogue kubelet completed {self.rogue.handshakes_ok} handshakes / {self.rogue.requests} requests")
        self.ok("delete", "pod", "rogue-pod", "--grace-period=0", "--force", "--wait=false")
        self.ok("delete", "node", "rogue-node", "--wait=false")
        self.passed(f"rogue self-signed kubelet refused before any request ({r.stderr.strip()[:120]})")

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
        self.passed("pods web + hostweb Running; extweb (kubelet-less node) + Service backend at the harness backend")

    def step_logs(self, kc: Path | None = None) -> None:
        out = self.ok("logs", "web", kubeconfig=kc)
        check(FAKE_LOG_LINE in out, f"kubectl logs web: {out!r}")
        out = self.ok("logs", "web", "-c", "app", "--timestamps", "--tail=1", kubeconfig=kc)
        check(re.match(r"\d{4}-\d\d-\d\dT", out) is not None and FAKE_LOG_LINE in out, f"--timestamps: {out!r}")
        r = self.kubectl("logs", "web", "--previous", kubeconfig=kc)
        check(r.returncode != 0 and "previous terminated container" in r.stderr, f"--previous: {r.stderr!r}")

    def step_exec(self, mode: str, kc: Path | None = None) -> None:
        env = {"KUBECTL_REMOTE_COMMAND_WEBSOCKETS": "false"} if mode == "spdy" else {}
        r = self.kubectl("-v=4", "exec", "web", "--", "sh", "-c", "echo out; echo err >&2; exit 3",
                         env=env, kubeconfig=kc)
        check(r.returncode == 3, f"exec ({mode}) exit {r.returncode}, want 3: {r.stderr!r}")
        check(r.stdout == "out\n", f"exec ({mode}) stdout {r.stdout!r}")
        check("err" in r.stderr, f"exec ({mode}) stderr {r.stderr!r}")
        if mode == "websocket":
            check("fallback" not in r.stderr.lower(), f"WebSocket exec fell back to SPDY: {r.stderr!r}")
        r = self.kubectl("exec", "-i", "web", "--", "cat", stdin="ping-stdin\n", env=env, kubeconfig=kc)
        check(r.returncode == 0 and r.stdout == "ping-stdin\n", f"exec -i cat ({mode}): {r.returncode} {r.stdout!r}")
        r = self.kubectl("exec", "web", "-c", "app", "--", "echo", "hello", env=env, kubeconfig=kc)
        check(r.returncode == 0 and r.stdout == "hello\n", f"exec echo ({mode}): {r.stdout!r}")

    def step_attach(self, mode: str, kc: Path | None = None) -> None:
        env = {"KUBECTL_REMOTE_COMMAND_WEBSOCKETS": "false"} if mode == "spdy" else {}
        r = self.kubectl("attach", "-i", "web", "-c", "app", stdin="hello-attach\n", env=env, kubeconfig=kc)
        check(r.returncode == 0 and "hello-attach" in r.stdout,
              f"attach -i ({mode}): {r.returncode} {r.stdout!r} {r.stderr!r}")

    def port_forward(self, mode: str, kc: Path | None = None) -> tuple[subprocess.Popen[str], int | None, str]:
        env = {**os.environ, "HOME": str(self.work)}
        if mode == "spdy":
            env["KUBECTL_PORT_FORWARD_WEBSOCKETS"] = "false"
        p = subprocess.Popen(
            [self.kubectl_bin, f"--kubeconfig={kc or self.kubeconfig}", f"--cache-dir={self.work / 'kcache'}",
             "port-forward", "pod/web", ":8080", "--address", "127.0.0.1"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True, env=env)
        self.children.append(p)
        lines: list[str] = []
        found: list[int] = []

        def reader() -> None:
            for line in p.stdout or ():
                lines.append(line)
                port = forwarded_port(line)
                if port is not None:
                    found.append(port)

        threading.Thread(target=reader, daemon=True).start()
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not found and p.poll() is None:
            time.sleep(0.05)
        return p, (found[0] if found else None), "".join(lines)

    def step_port_forward(self, mode: str, kc: Path | None = None) -> None:
        p, port, out = self.port_forward(mode, kc)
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
            p.terminate()
            p.wait(timeout=10)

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
                check(chans.get(1) == b"probe\n", f"WebSocket {proto} stdout {chans}")
            finally:
                s.close()
        code, rh, body, s = self.raw("POST", exec_path, dict(self.SPDY_HEADERS))
        s.close()
        check(code == 101 and rh.get("upgrade", "").lower() == "spdy/3.1",
              f"SPDY/3.1 exec: {code} {rh} {body[:200]!r}")
        self.passed("raw handshakes: WebSocket v5 + v4 (stdout relayed) and SPDY/3.1 -> 101")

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
        for mode, env in (("websocket", {}), ("spdy", {"KUBECTL_REMOTE_COMMAND_WEBSOCKETS": "false"})):
            forbidden(f"exec ({mode})", "pods/exec", self.kubectl("exec", "web", "--", "true", env=env, kubeconfig=kc))
            forbidden(f"attach ({mode})", "pods/attach",
                      self.kubectl("attach", "-i", "web", stdin="x\n", env=env, kubeconfig=kc))
        for mode in ("websocket", "spdy"):
            p, port, out = self.port_forward(mode, kc)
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
            p.terminate()
            try:
                _, err = p.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                _, err = p.communicate()
            check("forbidden" in (err or "").lower() and "pods/portforward" in (err or ""),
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
        self.passed("RBAC: limited SA token -> 403 on every connect subresource before upgrade/dial "
                    "(kubectl WS+SPDY, raw upgrades; no backend hit)")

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
        self.passed('RBAC: "get pods/exec" alone -> exec Forbidden (cannot create pods/exec)')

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
        for mode in ("websocket", "spdy"):
            self.step_exec(mode, kc)
            self.step_attach(mode, kc)
            self.step_port_forward(mode, kc)
        self.step_raw_proxies(kc)
        self.passed("RBAC: after granting the subresources the same SA succeeds on all of them")

    def run(self) -> None:
        try:
            self.start_server()
            self.step_discovery_and_node()
            self.step_kubelet_tls()
            self.step_rogue_kubelet()
            self.step_workloads()
            self.step_logs()
            self.passed("kubectl logs (+ --timestamps, --previous error)")
            for mode in ("websocket", "spdy"):
                self.step_exec(mode)
                self.passed(f"kubectl exec over {mode}: stdout/stderr/stdin/exit code 3")
                self.step_attach(mode)
                self.passed(f"kubectl attach -i over {mode}")
                self.step_port_forward(mode)
                self.passed(f"kubectl port-forward over {mode} (2 connections)")
            self.step_raw_proxies()
            self.passed("kubectl get --raw nodes/proxy, pods/proxy, services/proxy (hostNetwork pod refused)")
            self.step_raw_upgrades()
            self.step_rbac()
            self.stop_server()
        except BaseException:
            tail = self.server_log.read_text(errors="replace")[-4000:] if self.server_log.exists() else ""
            log(f"server log tail:\n{tail}")
            raise
        finally:
            self.cleanup()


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
    gate = Gate(args)
    started = time.monotonic()
    try:
        gate.run()
    except (GateFailure, subprocess.CalledProcessError, OSError) as e:
        print(f"apiserver-node-proxy gate: FAIL after {len(gate.checks)} checks: {e}")
        return 1
    print(json.dumps({"kubectl": KUBECTL_VERSION, "node_ip": gate.node_ip, "checks": gate.checks}, indent=1))
    print(f"apiserver-node-proxy gate: PASS ({len(gate.checks)} checks, {time.monotonic() - started:.1f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
