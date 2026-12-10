"""Test doubles for the release kubectl gates (`rk_release.py`): mock mTLS
HTTPS / WebSocket / SPDY servers, a mock `rustkube-server-single`, a scripted
`kubectl` (in-process) and a PTY-aware fake `kubectl` (subprocess), plus plain
HTTP / TCP-echo backends. Nothing here talks to a real cluster."""

from __future__ import annotations

import base64
import contextlib
import http.server
import json
import pathlib
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import urllib.parse
from typing import Any, Callable

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import rk_release as rk  # noqa: E402

# ---------------------------------------------------------------------------
# PKI (openssl CLI)
# ---------------------------------------------------------------------------


def _openssl(*args: str, cwd: pathlib.Path) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def make_pki(d: pathlib.Path) -> dict[str, pathlib.Path]:
    """CA + server (IP:127.0.0.1) + client certificates, X509-strict clean."""
    d.mkdir(parents=True, exist_ok=True)
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    _openssl("req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=rk-mock-ca",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)  # fmt: skip
    for name, eku, san in (("server", "serverAuth", "subjectAltName=IP:127.0.0.1\n"), ("client", "clientAuth", "")):
        (d / f"{name}.ext").write_text(
            f"{san}authorityKeyIdentifier=keyid\nbasicConstraints=critical,CA:FALSE\n"
            f"keyUsage=critical,digitalSignature\nextendedKeyUsage={eku}\n",
            encoding="utf-8",
        )
        _openssl("req", *ec, "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN=rk-mock-{name}/O=system:masters", cwd=d)
        _openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                 "-out", f"{name}.pem", "-days", "2", "-extfile", f"{name}.ext", cwd=d)  # fmt: skip
    return {n: d / n for n in ("ca.pem", "server.pem", "server.key", "client.pem", "client.key")}


def have_openssl() -> bool:
    return shutil.which("openssl") is not None


# ---------------------------------------------------------------------------
# Mock mTLS server with a raw-socket handler
# ---------------------------------------------------------------------------


def read_request(conn: socket.socket) -> tuple[str, str, dict[str, list[str]]]:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
    head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    method, path = head[0].split(" ")[:2]
    hdrs: dict[str, list[str]] = {}
    for line in head[1:]:
        k, _, v = line.partition(":")
        hdrs.setdefault(k.strip().lower(), []).append(v.strip())
    return method, path, hdrs


class MockServer:
    """Threaded (optionally mutual-TLS) server; `handler(conn, method, path, headers)`."""

    def __init__(self, handler: Callable[..., None], pki: dict[str, pathlib.Path] | None = None) -> None:
        self.handler = handler
        self.requests: list[tuple[str, str, dict[str, list[str]]]] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.ctx = None
        if pki is not None:
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctx.load_cert_chain(pki["server.pem"], pki["server.key"])
            self.ctx.load_verify_locations(pki["ca.pem"])
            self.ctx.verify_mode = ssl.CERT_REQUIRED
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(raw,), daemon=True).start()

    def _one(self, raw: socket.socket) -> None:
        try:
            conn = self.ctx.wrap_socket(raw, server_side=True) if self.ctx else raw
            with conn:
                method, path, hdrs = read_request(conn)
                self.requests.append((method, path, hdrs))
                self.handler(conn, method, path, hdrs)
        except (OSError, ssl.SSLError, ValueError):
            pass

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()

    def endpoint(self, pki: dict[str, pathlib.Path] | None = None) -> rk.Endpoint:
        ctx = None
        if pki is not None:
            ctx = ssl.create_default_context(cafile=str(pki["ca.pem"]))
            ctx.load_cert_chain(pki["client.pem"], pki["client.key"])
        return rk.Endpoint("127.0.0.1", self.port, ctx)


def server_frame(opcode: int, payload: bytes, fin: bool = True, masked: bool = False) -> bytes:
    head = bytes([(0x80 if fin else 0) | opcode])
    n = len(payload)
    mbit = 0x80 if masked else 0
    if n < 126:
        head += bytes([mbit | n])
    elif n < 65536:
        head += bytes([mbit | 126]) + struct.pack("!H", n)
    else:
        head += bytes([mbit | 127]) + struct.pack("!Q", n)
    if masked:
        mask = b"\x01\x02\x03\x04"
        return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return head + payload


def status_json(exit_code: int) -> bytes:
    if exit_code == 0:
        return b'{"metadata":{},"status":"Success"}'
    return json.dumps({
        "metadata": {}, "status": "Failure", "message": f"command terminated with non-zero exit code: exit status {exit_code}",
        "reason": "NonZeroExitCode", "details": {"causes": [{"reason": "ExitCode", "message": str(exit_code)}]},
    }).encode()  # fmt: skip


def ws_exec_handler(
    stdout: bytes = b"", exit_code: int = 0, *, protocol: str = "v5.channel.k8s.io", status: int = 101,
    bad_accept: bool = False, masked: bool = False, fragment: bool = False, send_status: bool = True, stdout_channel: int = 1,
) -> Callable[..., None]:  # fmt: skip
    def handler(conn: socket.socket, method: str, path: str, hdrs: dict[str, list[str]]) -> None:
        if status != 101:
            body = b'{"kind":"Status","code":%d}' % status
            conn.sendall(b"HTTP/1.1 %d Nope\r\nContent-Length: %d\r\n\r\n" % (status, len(body)) + body)
            return
        key = hdrs.get("sec-websocket-key", [""])[0]
        accept = rk.ws_accept(key + ("x" if bad_accept else ""))
        conn.sendall(
            f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {protocol}\r\n\r\n".encode()
        )
        frames = b""
        if stdout:
            data = bytes([stdout_channel]) + stdout
            if fragment and len(data) > 2:
                frames += server_frame(2, data[:2], fin=False) + server_frame(9, b"") + server_frame(0, data[2:], fin=True)
            else:
                frames += server_frame(2, data, masked=masked)
        if send_status:
            frames += server_frame(2, b"\x03" + status_json(exit_code))
        frames += server_frame(8, struct.pack("!H", 1000))
        conn.sendall(frames)
        with contextlib.suppress(OSError):
            conn.recv(1024)

    return handler


def spdy_handler(status: int = 101, upgrade: str = "SPDY/3.1", protocol: str = "v4.channel.k8s.io") -> Callable[..., None]:
    def handler(conn: socket.socket, method: str, path: str, hdrs: dict[str, list[str]]) -> None:
        if status != 101:
            conn.sendall(b"HTTP/1.1 %d Nope\r\nContent-Length: 0\r\n\r\n" % status)
            return
        conn.sendall(
            f"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: {upgrade}\r\n"
            f"X-Stream-Protocol-Version: {protocol}\r\n\r\n".encode()
        )

    return handler


def ws_handshake_handler(protocol: str) -> Callable[..., None]:
    def handler(conn: socket.socket, method: str, path: str, hdrs: dict[str, list[str]]) -> None:
        key = hdrs.get("sec-websocket-key", [""])[0]
        conn.sendall(
            f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {rk.ws_accept(key)}\r\nSec-WebSocket-Protocol: {protocol}\r\n\r\n".encode()
        )
        with contextlib.suppress(OSError):
            conn.recv(1024)

    return handler


# ---------------------------------------------------------------------------
# HTTP / echo backends (port-forward + kubectl proxy stand-ins)
# ---------------------------------------------------------------------------


class _QuietHTTPServer(http.server.ThreadingHTTPServer):
    """A client that gave up (timed out / closed) is expected in the
    serialized-responder tests; don't spray its BrokenPipe tracebacks."""

    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


class HttpBackend:
    """`routes`: path -> (status, body). `rendezvous_wait_s`: also serve the
    pf gate's `/cgi-bin/rv?tag=&idx=&n=` like the busybox CGI does (hold each
    request until `n` of its burst are in flight, else `rendezvous-timeout`).
    `serialize`: handle ONE request at a time (a serializing responder)."""

    def __init__(self, routes: dict[str, tuple[int, bytes]], rendezvous_wait_s: float | None = None, serialize: bool = False) -> None:
        routes_ = routes
        cond = threading.Condition()
        arrived: dict[str, set[str]] = {}
        one_at_a_time = threading.Lock()

        def rendezvous(path: str) -> bytes:
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
            tag, idx, n = q["tag"][0], q["idx"][0], int(q["n"][0])
            with cond:
                arrived.setdefault(tag, set()).add(idx)
                cond.notify_all()
                ok = cond.wait_for(lambda: len(arrived[tag]) >= n, timeout=rendezvous_wait_s)
                if not ok:
                    seen = len(arrived[tag])
                    arrived[tag].discard(idx)  # like the CGI: a timed-out stream is no longer present
                    return f"rendezvous-timeout {seen}/{n}\n".encode()
            return f"rendezvous {tag} {idx} {n}\n".encode()

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                return

            def handle_one(self) -> None:
                if rendezvous_wait_s is not None and self.path.startswith("/cgi-bin/rv?"):
                    status, body = 200, rendezvous(self.path)
                else:
                    status, body = routes_.get(self.path, (404, b"404 page not found\n"))
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if serialize:
                    with one_at_a_time:
                        self.handle_one()
                else:
                    self.handle_one()

        self.srv = _QuietHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


class EchoBackend:
    """Streaming TCP echo (each chunk is echoed as it arrives, so streams held
    open still get their echo); `truncate` withholds and finally drops that
    many trailing bytes (mutation); `serialize` serves ONE connection at a
    time, to completion (a serializing responder)."""

    def __init__(self, truncate: int = 0, serialize: bool = False) -> None:
        self.truncate, self.serialize = truncate, serialize
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            if self.serialize:
                self._echo(c)
            else:
                threading.Thread(target=self._echo, args=(c,), daemon=True).start()

    def _echo(self, c: socket.socket) -> None:
        with c, contextlib.suppress(OSError):
            held = b""
            while True:
                chunk = c.recv(65536)
                if not chunk:
                    break
                held += chunk
                if len(held) > self.truncate:
                    cut = len(held) - self.truncate
                    c.sendall(held[:cut])
                    held = held[cut:]

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()


# ---------------------------------------------------------------------------
# Scripted kubectl (in-process)
# ---------------------------------------------------------------------------


class FakeBg:
    """Stands in for `rk.BgProc`: stdout (a string, or a callable for output
    that appears later) / stderr, alive until stopped (or `alive` says not)."""

    def __init__(self, out: "str | Callable[[], str]", err: str = "", alive: "bool | Callable[[], bool]" = True,
                 on_stop: Callable[[], None] | None = None, complete: bool = True) -> None:  # fmt: skip
        self._out, self._err, self._alive, self.on_stop = out, err, alive, on_stop
        self.proc = type("P", (), {"returncode": None if alive else 1})()
        self.stopped = False
        #: Like `rk.BgProc.capture_complete`: set by `stop()` (`complete=False`: a
        #: writer outlived the bounded drain, the transcript may be cut off).
        self.complete = complete
        self.capture_complete: bool | None = None

    def stdout(self) -> str:
        return self._out() if callable(self._out) else self._out

    def stderr(self) -> str:
        return self._err

    def alive(self) -> bool:
        return (self._alive() if callable(self._alive) else self._alive) and not self.stopped

    def wait_for(self, pred: Callable[[str], Any], desc: str, timeout: float = 30.0) -> Any:
        got = pred(self.stdout())
        if not got:
            raise rk.GateError(f"{desc}: not seen in {self.stdout()[-200:]!r}")
        return got

    def stop(self, sig: int = 0) -> int:
        self.stopped = True
        self.capture_complete = self.complete
        if self.on_stop:
            self.on_stop()
        return 0


def split_as(args: tuple[str, ...]) -> tuple[str | None, tuple[str, ...]]:
    """(impersonated user, args without the leading `--as=` global flag)."""
    if args and args[0].startswith("--as="):
        return args[0][len("--as=") :], args[1:]
    return None, args


Responder = Callable[[tuple[str, ...], "str | None", "bytes | None"], "rk.KResult | tuple[int, bytes | str, str]"]


class ScriptedKubectl(rk.Kubectl):
    """kubectl whose `run` / `bg` are answered by Python callables; `argv`
    (used for PTY runs) points at `fake_tty_kubectl`. The responders receive
    the kubectl global flags the real argv would carry (`--as=` on the forced
    SPDY fallback leg) in front of the args (`split_as`)."""

    def __init__(self, respond: Responder, bg_respond: Callable[[tuple[str, ...], str | None], FakeBg] | None = None,
                 slot: str = "1.37", tty_script: pathlib.Path | None = None, home: pathlib.Path | None = None) -> None:  # fmt: skip
        home = home or pathlib.Path(tempfile.mkdtemp(prefix="rk-scripted-kubectl-"))
        super().__init__(pathlib.Path("/nonexistent/kubectl"), slot, f"v{slot}.0", home / "kubeconfig", home)
        self.respond, self.bg_respond, self.tty_script = respond, bg_respond, tty_script
        self.calls: list[tuple[tuple[str, ...], str | None]] = []
        self.extra_env: dict[str, str] = {}

    def env(self, transport: str | None = None) -> dict[str, str]:
        return {**super().env(transport), **self.extra_env}

    def argv(self, args: Any, transport: str | None = None) -> list[str]:
        return [sys.executable, str(self.tty_script or "/nonexistent"), *self.global_flags(args, transport), *args]

    def run(self, *args: str, stdin: bytes | None = None, timeout: float = 60.0, transport: str | None = None) -> rk.KResult:
        args = (*self.global_flags(args, transport), *args)
        self.calls.append((args, transport))
        r = self.respond(args, transport, stdin)
        if isinstance(r, rk.KResult):
            return r
        rc, out, err = r
        return rk.KResult(list(args), rc, out.encode() if isinstance(out, str) else out, err)

    def bg(self, *args: str, transport: str | None = None, stdin: bool = False) -> Any:
        args = (*self.global_flags(args, transport), *args)
        self.calls.append((args, transport))
        if self.bg_respond is None:
            raise rk.GateError(f"unexpected background kubectl {args}")
        b = self.bg_respond(args, transport)
        self.bg_procs.append(b)
        return b

    def stop_all_bg(self) -> None:
        self.bg_procs.clear()


def has(args: tuple[str, ...], *needles: str) -> bool:
    return all(n in args for n in needles)


# ---------------------------------------------------------------------------
# Subprocess fakes: kubectl on a PTY, rustkube-server-single
# ---------------------------------------------------------------------------

FAKE_TTY_KUBECTL = r'''
import os, sys, re
args = sys.argv[1:]
def size():
    s = os.get_terminal_size(0)
    return f"{s.lines} {s.columns}"
if "stty" in args:
    sys.stdout.write(size() + "\n"); sys.stdout.flush(); sys.exit(int(os.environ.get("FAKE_STTY_RC", "0")))
if "exit 5" in args:
    sys.stderr.write("command terminated with exit code 5\n"); sys.exit(int(os.environ.get("FAKE_EXIT_RC", "5")))
if args and args[-1] == "sh":
    import termios, tty
    sys.stdout.write("/ # "); sys.stdout.flush()
    buf = b""
    while True:
        ch = os.read(0, 1)
        if not ch:
            sys.exit(0)
        buf += ch
        if ch == b"\n":
            line = buf.decode().strip(); buf = b""
            if line == "stty size":
                out = size() if os.environ.get("FAKE_RESIZE_BROKEN") != "1" else "31 97"
                sys.stdout.write(out + "\n/ # "); sys.stdout.flush()
            elif line.startswith("exit"):
                sys.exit(int(line.split()[1]))
sys.exit(3)
'''

FAKE_SERVER = r'''
import json, os, signal, subprocess, sys, time, pathlib
argv = sys.argv[1:]
behavior = os.environ.get("FAKE_SERVER_BEHAVIOR", "clean")
data = pathlib.Path(argv[argv.index("--data-dir") + 1])
data.mkdir(parents=True, exist_ok=True)
(data / "argv.json").write_text(json.dumps(argv))
if behavior == "crash":
    sys.exit(7)
(data / "admin.kubeconfig").write_text("apiVersion: v1\nkind: Config\n")
if behavior == "leak":
    # Escapes into its own session: only the harness's child-subreaper adoption proves it is ours.
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)", str(data)], start_new_session=True)
if behavior == "leak-group":
    # Stays in the server's process group, ignores SIGTERM, outlives the server's clean exit 0.
    subprocess.Popen([sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(300)", "group-member"])
def term(*_):
    if behavior == "exit1":
        sys.exit(1)
    sys.exit(0)
signal.signal(signal.SIGTERM, signal.SIG_IGN if behavior == "ignore-term" else term)
while True:
    time.sleep(0.1)
'''

FAKE_READY_KUBECTL = r'''
import sys, os
args = sys.argv[1:]
if args[:3] == ["get", "--raw", "/readyz"]:
    sys.stdout.write("ok"); sys.exit(0)
sys.stderr.write("unexpected " + " ".join(args)); sys.exit(1)
'''


def write_script(path: pathlib.Path, body: str) -> pathlib.Path:
    path.write_text("#!" + sys.executable + "\n" + textwrap.dedent(body), encoding="utf-8")
    path.chmod(0o755)
    return path


def fake_bin_dir(d: pathlib.Path, mode: str = rk.MODE_FAKE) -> pathlib.Path:
    d.mkdir(parents=True, exist_ok=True)
    write_script(d / rk.SERVER_BIN, FAKE_SERVER)
    if mode == rk.MODE_REAL:
        for b in rk.REAL_BINS[1:]:
            write_script(d / b, "import sys\nsys.exit(0)\n")
    return d


def kubeconfig_view(pki: dict[str, pathlib.Path], port: int) -> dict[str, Any]:
    def b64(p: pathlib.Path) -> str:
        return base64.b64encode(p.read_bytes()).decode()

    return {
        "clusters": [{"name": "c", "cluster": {"server": f"https://127.0.0.1:{port}", "certificate-authority-data": b64(pki["ca.pem"])}}],
        "users": [{"name": "u", "user": {"client-certificate-data": b64(pki["client.pem"]), "client-key-data": b64(pki["client.key"])}}],
    }


def frame_payloads(raw: bytes) -> list[bytes]:
    """Decode masked client frames (for asserting what probes send)."""
    out, i = [], 0
    while i + 2 <= len(raw):
        n = raw[i + 1] & 0x7F
        j = i + 2
        if n == 126:
            n, j = struct.unpack("!H", raw[j : j + 2])[0], j + 2
        elif n == 127:
            n, j = struct.unpack("!Q", raw[j : j + 8])[0], j + 8
        mask = raw[j : j + 4]
        j += 4
        out.append(bytes(b ^ mask[k % 4] for k, b in enumerate(raw[j : j + n])))
        i = j + n
    return out


KLOG_WS = (
    'I1205 10:00:00.000001   4242 round_trippers.go:527] "Request" verb="GET" url="https://127.0.0.1:6443/api/v1/namespaces/x/pods/p/exec" headers=<\n'
    "\tSec-Websocket-Protocol: v5.channel.k8s.io,v4.channel.k8s.io,v3.channel.k8s.io,v2.channel.k8s.io,channel.k8s.io\n"
    "\tUser-Agent: kubectl/v1.37.3\n"
    " >\n"
)
KLOG_SPDY = (
    "I1205 10:00:00.000001   4242 round_trippers.go:466] curl -v -XPOST 'https://127.0.0.1:6443/api/v1/namespaces/x/pods/p/exec'\n"
    "I1205 10:00:00.000002   4242 round_trippers.go:473]     X-Stream-Protocol-Version: v4.channel.k8s.io\n"
    "I1205 10:00:00.000003   4242 round_trippers.go:473]     X-Stream-Protocol-Version: v3.channel.k8s.io\n"
)
KLOG_WS_PF = (
    'I1205 10:00:00.000001   4242 round_trippers.go:527] "Request" verb="GET" url="https://127.0.0.1:6443/api/v1/namespaces/x/pods/p/portforward" headers=<\n'
    "\tSec-Websocket-Protocol: SPDY/3.1+portforward.k8s.io\n >\n"
)
KLOG_SPDY_PF = (
    "I1205 10:00:00.000001   4242 round_trippers.go:466] curl -v -XPOST 'https://127.0.0.1:6443/api/v1/namespaces/x/pods/p/portforward'\n"
    "I1205 10:00:00.000002   4242 round_trippers.go:473]     X-Stream-Protocol-Version: portforward.k8s.io\n"
)
KLOG_FALLBACK = "I1205 10:00:00.000009   4242 fallback.go:47] RemoteCommand fallback: unable to upgrade connection\n"
KLOG_403 = 'I1205 10:00:00.000005   4242 round_trippers.go:632] "Response" status="403 Forbidden" milliseconds=2\n'
KLOG_PF_FALLBACK = "I1205 10:00:00.000009   4242 fallback_dialer.go:84] fallback to secondary dialer from primary dialer err: unable to upgrade connection\n"


def klog_101(header: str, protocol: str) -> str:
    """The `-v=8` `101 Switching Protocols` response block negotiating `protocol`."""
    upgrade = "websocket" if header == "Sec-Websocket-Protocol" else "SPDY/3.1"
    return (
        'I1205 10:00:00.000004   4242 round_trippers.go:632] "Response" status="101 Switching Protocols" headers=<\n'
        f"\tConnection: Upgrade\n\t{header}: {protocol}\n\tUpgrade: {upgrade}\n > milliseconds=3\n"
    )


KLOG_101_WS = klog_101("Sec-Websocket-Protocol", "v5.channel.k8s.io")
KLOG_101 = KLOG_101_SPDY = klog_101("X-Stream-Protocol-Version", "v4.channel.k8s.io")
KLOG_101_WS_PF = klog_101("Sec-Websocket-Protocol", "SPDY/3.1+portforward.k8s.io")
KLOG_101_SPDY_PF = klog_101("X-Stream-Protocol-Version", "portforward.k8s.io")
KLOG_LOGS_FALLBACK = "error attaching to ticker, falling back to logs: unable to upgrade connection\n"


def drop_101(text: str) -> str:
    """`text` without any `101 Switching Protocols` response block (mutation)."""
    for block in (KLOG_101_WS, KLOG_101_SPDY, KLOG_101_WS_PF, KLOG_101_SPDY_PF):
        text = text.replace(block, "")
    return text


def klog_rc(transport: str | None, sub: str = "exec", fallback: bool = False, status101: bool = True) -> str:
    """kubectl -v=8 stderr of ONE remotecommand connection to pods/p/<sub>."""
    ws, spdy = KLOG_WS.replace("/pods/p/exec", f"/pods/p/{sub}"), KLOG_SPDY.replace("/pods/p/exec", f"/pods/p/{sub}")
    if transport == "websocket" and not fallback:
        return ws + (KLOG_101_WS if status101 else "")
    if transport == "websocket":
        return ws + KLOG_FALLBACK + spdy + (KLOG_101_SPDY if status101 else "")
    return spdy + (KLOG_101_SPDY if status101 else "")


def klog_rc_forced_fallback(sub: str = "exec", rejected: bool = True) -> str:
    """kubectl v1.38 as the create-only RBAC user: WebSocket GET -> 403 ->
    `RemoteCommand fallback` -> SPDY POST -> 101 (`rejected=False`: no 403)."""
    ws = KLOG_WS.replace("/pods/p/exec", f"/pods/p/{sub}")
    return ws + (KLOG_403 if rejected else "") + KLOG_FALLBACK + KLOG_SPDY.replace("/pods/p/exec", f"/pods/p/{sub}") + KLOG_101_SPDY


def klog_pf_forced_fallback(rejected: bool = True) -> str:
    """kubectl v1.38 port-forward as the create-only RBAC user (WebSocket 403 -> SPDY -> 101)."""
    return KLOG_WS_PF + (KLOG_403 if rejected else "") + KLOG_PF_FALLBACK + KLOG_SPDY_PF + KLOG_101_SPDY_PF


def klog_pf(transport: str | None, fallback: bool = False) -> str:
    """kubectl -v=8 stderr of ONE port-forward connection."""
    if transport == "websocket" and not fallback:
        return KLOG_WS_PF + KLOG_101_WS_PF
    if transport == "websocket":
        return KLOG_WS_PF + KLOG_PF_FALLBACK + KLOG_SPDY_PF + KLOG_101_SPDY_PF
    return KLOG_SPDY_PF + KLOG_101_SPDY_PF


def tty_script(d: pathlib.Path) -> pathlib.Path:
    """The PTY fake kubectl; with `-v=8` it writes the transport evidence of
    its env's transport to stderr (`FAKE_TTY_FALLBACK=1`: WebSocket fallback;
    as the create-only `--as` user: the forced fallback, broken by
    `FAKE_TTY_FORCED=fallback-not-rejected|fallback-no-403`)."""
    head = (
        f"KLOG_WS = {klog_rc('websocket')!r}\nKLOG_SPDY = {klog_rc('spdy')!r}\n"
        f"KLOG_FALLBACK = {klog_rc('websocket', fallback=True)!r}\n"
        f"KLOG_FORCED = {klog_rc_forced_fallback()!r}\nKLOG_FORCED_NO403 = {klog_rc_forced_fallback(rejected=False)!r}\n"
        "import os as _os, sys as _sys\n"
        "if '-v=8' in _sys.argv[1:]:\n"
        "    _ws = _os.environ.get('KUBECTL_REMOTE_COMMAND_WEBSOCKETS', 'true') != 'false'\n"
        f"    if {'--as=' + rk.SPDY_FALLBACK_USER!r} in _sys.argv[1:]:\n"
        "        _f = _os.environ.get('FAKE_TTY_FORCED', '')\n"
        "        _sys.stderr.write(KLOG_WS if _f == 'fallback-not-rejected' else KLOG_FORCED_NO403 if _f == 'fallback-no-403' else KLOG_FORCED)\n"
        "    else:\n"
        "        _sys.stderr.write((KLOG_FALLBACK if _os.environ.get('FAKE_TTY_FALLBACK') == '1' else KLOG_WS) if _ws else KLOG_SPDY)\n"
        "    _sys.stderr.flush()\n"
    )
    return write_script(d / "fake_tty_kubectl.py", head + textwrap.dedent(FAKE_TTY_KUBECTL))


def re_escape(s: str) -> str:
    return re.escape(s)
