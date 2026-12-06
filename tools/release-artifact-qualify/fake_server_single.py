#!/usr/bin/env python3
"""Test-only stand-in for `rustkube-server-single` used by test_unit.py.

Speaks the same CLI (`--version`, `server --single-node --fake-runtime
--ephemeral --data-dir --bind-addr --metrics-bind-addr --kubeconfig`), writes
an admin kubeconfig carrying pre-generated loopback mTLS material
(FAKE_TLS_DIR), and serves /readyz, /version and ConfigMap CRUD + chunked
Watch over HTTPS. FAKE_* environment knobs inject the faults the harness must
reject. Never used against a real artifact.
"""

from __future__ import annotations

import base64
import json
import os
import pathlib
import queue
import signal
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

ENV = os.environ
KUBE_VERSION = ENV.get("FAKE_KUBE_VERSION", "v1.37.3")
# Mirrors rustkube-server-single main.rs: printed ONLY on the graceful path after the
# SIGINT/SIGTERM handler cancelled the run (qualify_artifact.GRACEFUL_SHUTDOWN_LINE).
GRACEFUL_SHUTDOWN_LINE = "rustkube-server-single stopped"


class PooledHTTPServer(HTTPServer):
    """Serves connections on a FIXED pool of pre-spawned worker threads.

    Like the real tokio server (a stable worker set), no thread is created or exits per request,
    so the harness's per-thread idle-wakeup sampling never sees a thread vanish mid-window.
    """

    def __init__(self, addr: tuple[str, int], handler: type, workers: int = 8) -> None:
        super().__init__(addr, handler)
        self.jobs: queue.SimpleQueue = queue.SimpleQueue()
        for _ in range(workers):
            threading.Thread(target=self._worker, daemon=True).start()

    def _worker(self) -> None:
        while True:
            request, client_address = self.jobs.get()
            try:
                self.finish_request(request, client_address)
            except Exception:
                self.handle_error(request, client_address)
            finally:
                self.shutdown_request(request)

    def process_request(self, request: Any, client_address: Any) -> None:
        self.jobs.put((request, client_address))


class Store:
    def __init__(self) -> None:
        self.cond = threading.Condition()
        self.rv = 100
        self.objs: dict[str, dict[str, Any]] = {}
        self.events: list[tuple[int, str, dict[str, Any]]] = []
        self.closing = False

    def bump(self, etype: str, obj: dict[str, Any]) -> dict[str, Any]:
        self.rv += 1
        obj = json.loads(json.dumps(obj))
        obj.setdefault("metadata", {})["resourceVersion"] = str(self.rv)
        if not (etype == "DELETED" and ENV.get("FAKE_WATCH_SKIP_DELETE") == "1"):
            self.events.append((self.rv, etype, obj))
        self.cond.notify_all()
        return obj


STORE = Store()
BASE = "/api/v1/namespaces/default/configmaps"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # quiet
        pass

    def send_json(self, code: int, obj: Any) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self) -> dict[str, Any]:
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self) -> None:
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path == "/readyz":
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if u.path == "/version":
            self.send_json(200, {
                "major": "1", "minor": "37", "gitVersion": KUBE_VERSION,
                "gitCommit": ENV.get("FAKE_GIT_COMMIT", "rustkube"),
                "compiler": ENV.get("FAKE_COMPILER", "rustc"), "platform": "linux/amd64",
            })
            return
        if u.path == BASE and q.get("watch") == ["true"]:
            self.watch(int(q.get("resourceVersion", ["0"])[0]), float(q.get("timeoutSeconds", ["10"])[0]))
            return
        if u.path == BASE:
            with STORE.cond:
                items: list[Any] = list(STORE.objs.values())
                rv = STORE.rv
            if ENV.get("FAKE_LIST_NULL_ITEM") == "1":
                items = [None]
            self.send_json(200, {"kind": "ConfigMapList", "metadata": {"resourceVersion": str(rv)}, "items": items})
            return
        if u.path.startswith(BASE + "/"):
            with STORE.cond:
                obj = STORE.objs.get(u.path[len(BASE) + 1:])
                if obj is not None:
                    obj = json.loads(json.dumps(obj))
                    if obj.get("data") == {"k": "v2"}:
                        if ENV.get("FAKE_STALE_GET_AFTER_PUT") == "1":
                            obj["data"] = {"k": "v1"}
                        if ENV.get("FAKE_WRONG_RV_AFTER_PUT") == "1":
                            obj["metadata"]["resourceVersion"] = "999999"
            self.send_json(200, obj) if obj else self.send_json(404, {"kind": "Status", "code": 404})
            return
        self.send_json(404, {"kind": "Status", "code": 404})

    def do_POST(self) -> None:
        obj = self.body()
        name = obj["metadata"]["name"]
        with STORE.cond:
            if name in STORE.objs:
                self.send_json(409, {"kind": "Status", "code": 409})
                return
            obj["metadata"]["uid"] = f"uid-{name}"
            stored = STORE.bump("ADDED", obj)
            STORE.objs[name] = stored
        self.send_json(201, stored)

    def do_PUT(self) -> None:
        name = urlsplit(self.path).path[len(BASE) + 1:]
        obj = self.body()
        with STORE.cond:
            cur = STORE.objs.get(name)
            if cur is None:
                self.send_json(404, {"kind": "Status", "code": 404})
                return
            want = obj["metadata"].get("resourceVersion")
            if want and want != cur["metadata"]["resourceVersion"]:
                self.send_json(409, {"kind": "Status", "code": 409})
                return
            obj["metadata"]["uid"] = cur["metadata"]["uid"]
            stored = STORE.bump("MODIFIED", obj)
            STORE.objs[name] = stored
        self.send_json(200, stored)

    def do_DELETE(self) -> None:
        name = urlsplit(self.path).path[len(BASE) + 1:]
        with STORE.cond:
            cur = STORE.objs.pop(name, None)
            if cur is None:
                self.send_json(404, {"kind": "Status", "code": 404})
                return
            stored = STORE.bump("DELETED", cur)
        self.send_json(200, stored)
        if ENV.get("FAKE_EXIT_ZERO_BEFORE_SIGTERM") == "1":
            def _self_exit() -> None:
                time.sleep(0.05)
                os._exit(0)
            threading.Thread(target=_self_exit, daemon=True).start()

    def chunk(self, data: bytes) -> None:
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def watch(self, from_rv: int, timeout_s: float) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        deadline = time.monotonic() + timeout_s
        sent = from_rv
        try:
            while time.monotonic() < deadline:
                with STORE.cond:
                    pending = [(rv, t, o) for rv, t, o in STORE.events if rv > sent]
                    if not pending:
                        if STORE.closing:
                            break
                        STORE.cond.wait(0.2)
                        continue
                for rv, t, o in pending:
                    self.chunk(json.dumps({"type": t, "object": o}).encode() + b"\n")
                    sent = rv
            self.wfile.write(b"0\r\n\r\n")
        except OSError:
            pass
        self.close_connection = True


def write_kubeconfig(path: pathlib.Path, port: int, tls: pathlib.Path) -> None:
    def b64(name: str) -> str:
        return base64.b64encode((tls / name).read_bytes()).decode()

    server_url = ENV.get("FAKE_KUBECONFIG_SERVER") or f"https://127.0.0.1:{port}"
    text = (
        "apiVersion: v1\nkind: Config\nclusters:\n- name: rk\n  cluster:\n"
        f"    server: {server_url}\n"
        f"    certificate-authority-data: {b64('ca.crt')}\n"
        "users:\n- name: admin\n  user:\n"
        f"    client-certificate-data: {b64('client.crt')}\n"
        f"    client-key-data: {b64('client.key')}\n"
        "contexts:\n- name: rk\n  context: {cluster: rk, user: admin}\ncurrent-context: rk\n"
    )
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


def main(argv: list[str]) -> int:
    if argv[:1] in (["--version"], ["-V"]):
        sys.stdout.write(ENV.get("FAKE_VERSION_LINE", f"rustkube-server-single 0.0.1 (kubernetes {KUBE_VERSION})") + "\n")
        return int(ENV.get("FAKE_VERSION_RC", "0"))
    if argv[:2] != ["server", "--single-node"]:
        sys.stderr.write(f"fake: unexpected argv {argv}\n")
        return 64
    opts: dict[str, str] = {}
    i = 2
    while i < len(argv):
        a = argv[i]
        if a in ("--fake-runtime", "--ephemeral"):
            opts[a] = "1"
            i += 1
        else:
            opts[a] = argv[i + 1]
            i += 2
    for req in ("--fake-runtime", "--ephemeral", "--data-dir", "--bind-addr", "--kubeconfig"):
        if req not in opts:
            sys.stderr.write(f"fake: missing {req}\n")
            return 64
    if ENV.get("FAKE_EARLY_EXIT_WITH_ORPHAN") == "1":
        child = subprocess.Popen(
            ["sleep", "60"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=(ENV.get("FAKE_ORPHAN_DETACHED") == "1"),
        )
        pid_file = ENV.get("FAKE_ORPHAN_PID_FILE")
        if pid_file:
            pathlib.Path(pid_file).write_text(str(child.pid))
        return 3
    if ENV.get("FAKE_CRASH_ON_START") == "1":
        return 3
    time.sleep(float(ENV.get("FAKE_START_DELAY_S", "0")))
    pad = bytearray(int(float(ENV.get("FAKE_RSS_PAD_MIB", "0")) * 1024 * 1024))
    for j in range(0, len(pad), 4096):
        pad[j] = 1
    tls = pathlib.Path(ENV["FAKE_TLS_DIR"])
    host, port = opts["--bind-addr"].rsplit(":", 1)
    srv = PooledHTTPServer((host, int(port)), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(tls / "server.crt"), str(tls / "server.key"))
    ctx.load_verify_locations(str(tls / "ca.crt"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    if ENV.get("FAKE_LEAK_TMP") == "1":
        (pathlib.Path(ENV["TMPDIR"]) / "rk-leaked.tmp").write_text("leak")
    if ENV.get("FAKE_SPAWN_ORPHAN") == "1":
        child = subprocess.Popen(
            ["sleep", "60"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        pid_file = ENV.get("FAKE_ORPHAN_PID_FILE")
        if pid_file:
            pathlib.Path(pid_file).write_text(str(child.pid))
    if ENV.get("FAKE_SPAWN_DETACHED_ORPHAN") == "1":
        child = subprocess.Popen(
            ["sleep", "60"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        pid_file = ENV.get("FAKE_ORPHAN_PID_FILE")
        if pid_file:
            pathlib.Path(pid_file).write_text(str(child.pid))
    if ENV.get("FAKE_PRINT_STOPPED_EARLY") == "1":
        # A shutdown line logged BEFORE any SIGTERM must never be credited as attribution.
        sys.stdout.write(GRACEFUL_SHUTDOWN_LINE + "\n")
        sys.stdout.flush()
    write_kubeconfig(pathlib.Path(opts["--kubeconfig"]), int(port), tls)
    pid_file = ENV.get("FAKE_PID_FILE")
    if pid_file:
        tmp = pathlib.Path(pid_file + ".tmp")
        tmp.write_text(str(os.getpid()))
        os.replace(tmp, pid_file)

    stop = threading.Event()
    by_signal = threading.Event()

    def on_term(_sig: int, _frm: Any) -> None:
        if ENV.get("FAKE_IGNORE_SIGTERM") == "1":
            return
        by_signal.set()
        stop.set()

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    if ENV.get("FAKE_IGNORE_SIGTERM_EXIT_ON_CONT") == "1":
        # Ignores SIGTERM entirely, then exits rc=0 "on its own" once resumed (SIGCONT): a clean
        # exit that is NOT the result of a SIGTERM handler, so it must not be attributed.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGCONT, lambda *_a: stop.set())
    exit_file = ENV.get("FAKE_EXIT_ZERO_ON_FILE")
    if exit_file:
        def _exit_when_told() -> None:
            while not os.path.exists(exit_file):
                time.sleep(0.01)
            os._exit(0)
        threading.Thread(target=_exit_when_told, daemon=True).start()
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    while not stop.wait(0.1):
        pass
    with STORE.cond:
        STORE.closing = True
        STORE.cond.notify_all()
    srv.shutdown()
    srv.server_close()
    del pad
    rc = int(ENV.get("FAKE_EXIT_CODE", "0"))
    if rc == 0 and by_signal.is_set():
        sys.stdout.write(GRACEFUL_SHUTDOWN_LINE + "\n")
        sys.stdout.flush()
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
