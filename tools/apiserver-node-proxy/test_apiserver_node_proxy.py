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
  * real-runtime TTY attach (R4 P1, never skipped): the same release
    `rustkube-server-single` with `--spawn-runtime` (real `rustkube-anchor` +
    `rustkube-rt` + `rustkube-launch`, never `--fake-runtime`), inside fresh
    net+mount+pid namespaces (root, or a delegated rootless user namespace)
    with a stock CNI bridge and a hermetic busybox image. A `tty: true,
    stdin: true` Pod echoes every typed line together with the
    `stty size` of its own PTY; the real pinned `kubectl attach -it` runs on
    a PTY of this harness (WebSocket and SPDY/3.1), the harness types input
    and resizes its terminal 43x132 -> 31x105 (`TIOCSWINSZ`: kubectl gets
    SIGWINCH and sends the resize), and the typed lines and the new size must
    come back from the payload; the container's PTY is also read from the
    host side (`TIOCGWINSZ` on `/proc/<payload>/fd/0`).

The run passes only when it recorded exactly `EXPECTED_CHECKS`. The default
temp work dir is removed on exit (a `--work-dir` is kept: the real-runtime
phase runs in a fresh `rt-run-*` directory inside it and never touches
anything that was already there; relative paths are made absolute first).
Verdicts never rely
on Python `assert` (the gate is also run with `PYTHONOPTIMIZE=1/2`). A
`--report` is replaced atomically (tmp + fsync + rename): a termination signal
that lands at any point before the PASS report is committed and printed --
including during its JSON serialization, write, fsync or rename -- turns the
run into an interrupted FAIL report and exit `128 + signum`.
`--self-test` runs the offline unit tests.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import hashlib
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
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import termios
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


# Real-runtime TTY attach phase (R4 P1): recorded by the namespaced inner run
# (`--rt-tty-inner`) in exactly this order and required for a PASS.
RT_CHECKS: tuple[str, ...] = (
    "rt-server-start",
    "rt-tty-pod",
    "rt-tty-attach-websocket",
    "rt-tty-attach-spdy",
    "rt-sigterm-exit-0",
)
FIRST_POD_DIR = SCRIPT_DIR.parent / "first-pod-single-node"  # hermetic busybox OCI image + registry
RT_BINS = ("rustkube-anchor", "rustkube-rt", "rustkube-launch")
RT_TOOLS = ("unshare", "setsid", "ip", "mount")
RT_NODE_NAME = "rk-np-rt"
RT_POD = "tty-echo"
RT_POD_CIDR = "10.244.0.0/16"
RT_CNI_SUBNET = "10.244.0.0/24"
RT_CNI_GATEWAY = "10.244.0.1"
RT_CNI_BRIDGE = "rknp0"
RT_CNI_NET = "rk-np-gate"
RT_RUN_DIR = Path("/run/rustkube")  # private tmpfs /run of the inner mount namespace
RT_TIMEOUT = 900.0
# Terminal size kubectl starts with, then the resize the harness performs.
RT_TTY_SIZES: tuple[tuple[int, int], tuple[int, int]] = ((43, 132), (31, 105))
# The container payload: echoes every typed line with the size of its own PTY.
TTY_PAYLOAD = (
    "/bin/busybox stty -echo 2>/dev/null\n"
    "echo RK-TTY-READY\n"
    "while IFS= read -r l; do printf 'RK-GOT[%s] size=%s\\n' \"$l\" \"$(/bin/busybox stty size)\"; done\n"
    "echo RK-TTY-EOF\n"
)
ISOLATIONS = ("root", "rootless-auto", "rootless-root")
# Stock containernetworking/plugins (the same pin as tools/first-pod-single-node).
CNI_PLUGINS_VERSION = "v1.9.0"
CNI_PLUGINS_SHA256_AMD64 = "58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28"
UNIX98_PTY_MAJORS = range(136, 144)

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
    *RT_CHECKS,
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


# ------------------------------------------------- durable report (R4 P1)


def write_report_atomic(path: Path, doc: dict[str, Any], proceed: Callable[[], bool] | None = None) -> bool:
    """Durably replaces `path` with the JSON `doc`: a temp file next to it is
    written and fsynced, `proceed()` (if given) is asked right before the
    rename -- False abandons the write, `path` untouched -- then the temp file
    is renamed over `path` and the directory fsynced. Returns whether `path`
    now holds `doc`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        data = json.dumps(doc, indent=1, sort_keys=True) + "\n"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if proceed is not None and not proceed():
            tmp.unlink()
            return False
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return True


# --------------------------------------------- real-runtime TTY attach (R4 P1)

TTY_REPLY_RE = re.compile(r"RK-GOT\[([^\]\r\n]*)\] size=(\d+) (\d+)")


def tty_replies(transcript: str) -> list[tuple[str, tuple[int, int]]]:
    """`(typed line, (rows, cols))` of every payload reply in a transcript."""
    return [(m.group(1), (int(m.group(2)), int(m.group(3)))) for m in TTY_REPLY_RE.finditer(transcript)]


def tty_session_problems(transcript: str, typed: list[tuple[str, str]], initial: tuple[int, int],
                         resized: tuple[int, int]) -> list[str]:
    """Why an attach transcript does not prove that typed input and the
    terminal resize reached the payload. `typed` is `(line, phase)` in the
    order typed, phase `initial` (before the resize) or `resized`. Required:
    a line typed before the resize answered with the `initial` size, one
    typed after it answered with `resized`; every reply echoes a line that
    was typed, at most once; once the resize was seen it never reverts."""
    replies = tty_replies(transcript)
    phase_of = dict(typed)
    problems = []
    if not replies:
        problems.append("the payload echoed no typed input")
    seen: dict[str, int] = {}
    for line, _ in replies:
        seen[line] = seen.get(line, 0) + 1
        if line not in phase_of:
            problems.append(f"the payload echoed {line!r}, which was never typed (input lost or mangled)")
    problems += [f"{line!r} echoed {n} times" for line, n in seen.items() if n > 1]
    if not any(phase_of.get(line) == "initial" and size == initial for line, size in replies):
        problems.append(f"no line typed before the resize came back with the initial size {initial[0]}x{initial[1]}")
    if not any(phase_of.get(line) == "resized" and size == resized for line, size in replies):
        problems.append(f"no line typed after the resize came back with the new size {resized[0]}x{resized[1]}")
    after = False
    for line, size in replies:
        if phase_of.get(line) == "resized" and size == resized:
            after = True
        elif after:
            problems.append(f"after the resize reached the payload, {line!r} saw {size[0]}x{size[1]}")
    return problems


def set_winsize(fd: int, rows: int, cols: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def get_winsize(fd: int) -> tuple[int, int]:
    rows, cols, _, _ = struct.unpack("HHHH", fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\0" * 8))
    return rows, cols


class TtySession:
    """`argv` (a terminal client such as `kubectl attach -it`) on a fresh PTY
    of this harness whose slave is its stdin, stdout and controlling
    terminal (`setsid --ctty`), so a `TIOCSWINSZ` on the master delivers
    SIGWINCH to it like a real terminal resize. stderr goes to a file; the
    master is drained by a thread into `transcript()`."""

    def __init__(self, argv: list[str], env: dict[str, str], size: tuple[int, int], stderr_path: Path) -> None:
        self.master, slave = os.openpty()
        self.err = stderr_path.open("wb")
        self.buf = bytearray()
        self.lock = threading.Lock()
        try:
            set_winsize(slave, *size)
            self.proc = subprocess.Popen(["setsid", "--ctty", *argv], stdin=slave, stdout=slave,
                                         stderr=self.err, env=env, close_fds=True)
        except BaseException:
            os.close(self.master)
            self.err.close()
            raise
        finally:
            os.close(slave)
        self.reader = threading.Thread(target=self._drain, daemon=True)
        self.reader.start()

    def _drain(self) -> None:
        while True:
            try:
                chunk = os.read(self.master, 65536)
            except OSError:  # EIO: every slave fd is closed
                return
            if not chunk:
                return
            with self.lock:
                self.buf += chunk

    def transcript(self) -> str:
        with self.lock:
            return self.buf.decode("utf-8", errors="replace")

    def type(self, text: str) -> None:
        os.write(self.master, text.encode())

    def resize(self, rows: int, cols: int) -> None:
        set_winsize(self.master, rows, cols)

    def alive(self) -> bool:
        return self.proc.poll() is None

    def close(self) -> None:
        """Idempotent: stops the client, drains the master, closes the fds."""
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.reader.join(timeout=5)
        if self.master >= 0:
            os.close(self.master)
            self.master = -1
        self.err.close()


def drive_tty_session(sess: TtySession, initial: tuple[int, int], resized: tuple[int, int], nonce: str,
                      timeout: float = 60.0, interval: float = 0.5) -> list[tuple[str, str]]:
    """Types probe lines until the payload answers one with the `initial`
    size, resizes the terminal to `resized`, types probe lines until one is
    answered with `resized`. Returns the `(line, phase)` typed; raises
    `GateFailure` when a phase is not confirmed within `timeout`."""
    typed: list[tuple[str, str]] = []

    def probe(phase: str, want: tuple[int, int]) -> None:
        deadline = time.monotonic() + timeout
        n = 0
        while time.monotonic() < deadline:
            check(sess.alive(), f"terminal client exited ({sess.proc.returncode}) during the {phase} probe; "
                                f"transcript tail {sess.transcript()[-400:]!r}")
            line = f"rk-{nonce}-{phase}-{n}"
            n += 1
            sess.type(line + "\r")
            typed.append((line, phase))
            end = min(deadline, time.monotonic() + interval)
            while True:
                replies = dict(tty_replies(sess.transcript()))
                if any(replies.get(t) == want for t, p in typed if p == phase):
                    return
                if line in replies or time.monotonic() >= end:
                    break
                time.sleep(0.02)
        replies = [(t, s) for t, s in tty_replies(sess.transcript()) if dict(typed).get(t) == phase]
        raise GateFailure(f"the payload never answered a line typed in the {phase} phase with its PTY size "
                          f"{want[0]}x{want[1]} within {timeout:.0f}s (replies {replies[-3:]}); "
                          f"transcript tail {sess.transcript()[-400:]!r}")

    probe("initial", initial)
    sess.resize(*resized)
    probe("resized", resized)
    return typed


def proc_table(root: Path = Path("/proc")) -> list[dict[str, Any]]:
    """`pid`, `ppid`, `comm`, `state` and `argv` of every process."""
    out = []
    for d in root.iterdir():
        if not d.name.isdigit():
            continue
        try:
            st = (d / "stat").read_text()
            comm = (d / "comm").read_text().strip()
            argv = [a.decode(errors="replace") for a in (d / "cmdline").read_bytes().split(b"\0") if a]
        except OSError:
            continue
        rest = st[st.rfind(")") + 2:].split()
        if len(rest) < 2:
            continue
        out.append({"pid": int(d.name), "ppid": int(rest[1]), "comm": comm, "state": rest[0], "argv": argv})
    return out


def find_payload(procs: list[dict[str, Any]], marker: str) -> int | None:
    """The payload shell: the live process whose argv carries `marker` and
    whose parent does not (its `$(...)` subshells do)."""
    hits = {p["pid"]: p for p in procs if p["state"] != "Z" and marker in p["argv"]}
    roots = sorted(pid for pid, p in hits.items() if p["ppid"] not in hits)
    return roots[0] if roots else None


CGROUP_POD_CTR_RE = re.compile(r"/pod-([0-9A-Za-z_-]+)/ctr-[^/\s]+$")


def payload_problems(cgroup_text: str, pod_uid: str, managed_prefix: str, fd0_mode: int, fd0_rdev: int) -> list[str]:
    """Why the payload process is not a real `tty: true` container of this
    runtime: its cgroup v2 leaf must be `<managed_prefix>.../pod-<uid>/ctr-*`
    and its stdin a Unix98 PTY slave."""
    problems = []
    path = next((line[3:] for line in cgroup_text.splitlines() if line.startswith("0::")), "")
    m = CGROUP_POD_CTR_RE.search(path)
    if not m or m.group(1) not in (pod_uid, pod_uid.replace("-", "_")):
        problems.append(f"payload cgroup {path!r} is not a container cgroup of pod {pod_uid}")
    if not path.startswith(managed_prefix):
        problems.append(f"payload cgroup {path!r} is outside the server-owned runtime subtree {managed_prefix}*")
    if not stat.S_ISCHR(fd0_mode) or os.major(fd0_rdev) not in UNIX98_PTY_MAJORS:
        problems.append(f"payload stdin is not a PTY slave (mode {fd0_mode:o}, rdev {os.major(fd0_rdev)}:"
                        f"{os.minor(fd0_rdev)})")
    return problems


RUNTIME_READY_RE = re.compile(r"runtime ready: rustkube-anchor pid=(\d+) rustkube-rt pid=(\d+) cgroup=(\S+)")


def runtime_ready_problems(server_log: str, cg_parent: Path,
                           comm_of: Callable[[int], str | None]) -> list[str]:
    """Why the server log does not prove a live managed real runtime: the
    `runtime ready` line names live `rustkube-anchor` / `rustkube-rt`
    processes and a server-owned cgroup `<cg_parent>/rk-managed-*`."""
    m = RUNTIME_READY_RE.search(server_log)
    if not m:
        return ["server log has no `runtime ready: rustkube-anchor pid=.. rustkube-rt pid=.. cgroup=..` line"]
    problems = []
    for pid, name in ((int(m.group(1)), "rustkube-anchor"), (int(m.group(2)), "rustkube-rt")):
        got = comm_of(pid)
        if got != name:
            problems.append(f"{name} pid {pid} is {got!r}, not a live {name}")
    if not m.group(3).startswith(f"{cg_parent}/rk-managed-"):
        problems.append(f"runtime cgroup {m.group(3)} is not an owned subtree {cg_parent}/rk-managed-*")
    return problems


def live_comm(pid: int, root: Path = Path("/proc")) -> str | None:
    try:
        st = (root / str(pid) / "stat").read_text()
        if st[st.rfind(")") + 2:].split()[0] == "Z":
            return None
        return (root / str(pid) / "comm").read_text().strip()
    except (OSError, IndexError):
        return None


def mounts_under(mountinfo: str, prefixes: list[Path]) -> list[str]:
    """Mount points (field 5 of `/proc/self/mountinfo`) strictly below one of
    `prefixes`."""
    out = []
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        mp = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[4])
        if any(mp.startswith(f"{p}/") for p in prefixes):
            out.append(mp)
    return out


def leftover_problems(procs: list[dict[str, Any]], marker: str, mounts: list[str], cgroups: list[str]) -> list[str]:
    """What survived a real-runtime server's SIGTERM exit: runtime or payload
    processes, mounts under its data / runtime dirs, cgroups under its rt
    parent."""
    problems = [f"leaked process {p['pid']} {p['comm']} ({' '.join(p['argv'])[:80]})" for p in procs
                if p["state"] != "Z" and (p["comm"] in RT_BINS or marker in p["argv"])]
    problems += [f"leaked mount {m}" for m in mounts]
    problems += [f"leaked cgroup {c}" for c in cgroups]
    return problems


def rt_server_cmd(server_bin: str, data: Path, api_port: int, kubeconfig: Path, bin_dir: Path, cg_parent: Path,
                  cni_conf: Path, cni_bin: Path, registry_port: int) -> list[str]:
    """The real-runtime server: the release binary owning `rustkube-anchor` +
    `rustkube-rt` (`--spawn-runtime`), never the fake runtime."""
    return [server_bin, "server", "--single-node", "--spawn-runtime", "--stop-runtime-on-exit", "--ephemeral",
            "--data-dir", str(data), "--bind-addr", f"127.0.0.1:{api_port}", "--no-metrics", "--no-proxy",
            "--node-name", RT_NODE_NAME, "--node-ip", "127.0.0.1", "--kubeconfig", str(kubeconfig),
            "--pod-cidr", RT_POD_CIDR, "--runtime-socket", str(RT_RUN_DIR / "rt.sock"),
            "--runtime-bin-dir", str(bin_dir), "--rt-cgroup-parent", str(cg_parent),
            "--cni-conf-dir", str(cni_conf), "--cni-bin-dir", str(cni_bin),
            "--insecure-registry", f"127.0.0.1:{registry_port}"]


def rt_server_cmd_problems(cmd: list[str]) -> list[str]:
    """Why `cmd` is not a real-runtime server command line."""
    problems = []
    if any(a == "--fake-runtime" or a.startswith("--fake-runtime=") for a in cmd):
        problems.append("--fake-runtime is not allowed in the real-runtime TTY attach phase")
    if "--spawn-runtime" not in cmd:
        problems.append("--spawn-runtime (real rustkube-anchor + rustkube-rt) missing")
    for flag in ("--runtime-bin-dir", "--rt-cgroup-parent", "--cni-conf-dir", "--cni-bin-dir"):
        if flag not in cmd:
            problems.append(f"{flag} missing")
    return problems


def unshare_args(isolation: str) -> list[str]:
    """`unshare` options for the inner run: fresh net + mount + pid
    namespaces (killed with the harness), plus a user namespace when
    rootless (the same mappings as tools/first-pod-single-node)."""
    ns = ["--net", "--mount", "--pid", "--fork", "--mount-proc", "--propagation", "private", "--kill-child"]
    if isolation == "root":
        return ns
    if isolation == "rootless-auto":
        return ["--user", "--map-auto", "--map-root-user", *ns]
    if isolation == "rootless-root":
        return ["--user", "--map-root-user", *ns]
    raise GateFailure(f"unknown isolation {isolation!r}, want one of {ISOLATIONS}")


def userns_map(isolation: str) -> list[str]:
    return {"rootless-auto": ["--map-auto", "--map-root-user"], "rootless-root": ["--map-root-user"]}.get(isolation, [])


def rt_plan(args: argparse.Namespace) -> dict[str, Any]:
    """Validates everything the real-runtime phase needs. It is part of the
    gate: a missing prerequisite FAILS the run, it is never skipped."""
    problems = []
    bin_dir = Path(args.runtime_bin_dir) if args.runtime_bin_dir else Path(args.server_bin).resolve().parent
    problems += [f"{bin_dir / b} missing or not executable" for b in RT_BINS if not os.access(bin_dir / b, os.X_OK)]
    busybox = args.busybox or shutil.which("busybox")
    if not busybox or not Path(busybox).is_file():
        problems.append("a static busybox is required for the hermetic image (--busybox)")
    if not args.cni_tgz and not args.cni_bin_dir:
        problems.append("stock CNI plugins required: --cni-tgz (pinned archive) or --cni-bin-dir")
    isolation = args.rt_isolation
    if isolation == "auto":
        isolation = "root" if os.geteuid() == 0 else ""
        if not isolation:
            problems.append("not root: run via run.sh (rootless user namespace in a delegated systemd scope) "
                            "or pass --rt-isolation")
    problems += [f"missing tool {t}" for t in RT_TOOLS if shutil.which(t) is None]
    check(not problems, "the real-runtime TTY attach phase cannot run (it is required, never skipped): "
                        + "; ".join(problems))
    return {"bin_dir": bin_dir, "busybox": str(Path(busybox or "").resolve()), "isolation": isolation,
            "unshare": shutil.which("unshare") or "unshare"}


def prepare_cni(args: argparse.Namespace, rt_dir: Path, sha256: str = CNI_PLUGINS_SHA256_AMD64) -> Path:
    """The CNI plugin dir: an explicit `--cni-bin-dir`, or `bridge`,
    `host-local` and `loopback` extracted into this run from the pinned
    `--cni-tgz` after its sha256 is re-verified."""
    if args.cni_bin_dir:
        d = Path(args.cni_bin_dir)
    else:
        tgz = Path(args.cni_tgz)
        h = hashlib.sha256()
        with tgz.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        check(h.hexdigest() == sha256, f"sha256 mismatch for {tgz}: {h.hexdigest()} != pinned {sha256}")
        d = rt_dir / "cni-bin"
        d.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tgz, "r:gz") as tf:
            names = {m.name.removeprefix("./"): m for m in tf.getmembers()}
            for name in ("bridge", "host-local", "loopback"):
                member = names.get(name)
                check(member is not None and member.isfile(), f"{tgz} has no regular file ./{name}")
                src = tf.extractfile(member) if member is not None else None
                check(src is not None, f"cannot read ./{name} from {tgz}")
                if src is not None:
                    with src, open(d / name, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                os.chmod(d / name, 0o755)
    for p in ("bridge", "host-local"):
        check(os.access(d / p, os.X_OK), f"missing CNI plugin {d / p}")
    return d


def write_cni_conf(net_d: Path, ipam_dir: Path) -> None:
    net_d.mkdir(parents=True, exist_ok=True)
    ipam_dir.mkdir(parents=True, exist_ok=True)
    conf = {"cniVersion": "1.0.0", "name": RT_CNI_NET, "plugins": [{
        "type": "bridge", "bridge": RT_CNI_BRIDGE, "isGateway": True, "ipMasq": False, "hairpinMode": False,
        "ipam": {"type": "host-local", "dataDir": str(ipam_dir),
                 "ranges": [[{"subnet": RT_CNI_SUBNET, "gateway": RT_CNI_GATEWAY}]],
                 "routes": [{"dst": "0.0.0.0/0"}]}}]}
    (net_d / "10-rk-np-gate.conflist").write_text(json.dumps(conf, indent=1))


def rt_run_dir(work: Path) -> Path:
    """A fresh, absolute, 0700 per-run directory inside `work` for the
    real-runtime phase (never a reused fixed name)."""
    d = Path(os.path.abspath(tempfile.mkdtemp(prefix="rt-run-", dir=work)))
    os.chmod(d, 0o700)
    return d


PATH_ARGS = ("server_bin", "work_dir", "report", "runtime_bin_dir", "busybox", "cni_tgz", "cni_bin_dir")


def anchor_path(p: str) -> str:
    """R6 P1: `p` made absolute against the invocation directory with the
    kernel's traversal semantics, never `os.path.abspath`'s lexical `..`
    collapsing: with `current -> release/bin`, `current/../report.json`
    names `release/report.json`, not `./report.json`. The directory part
    is resolved through the filesystem (`os.path.realpath`), so the result
    holds no `.` / `..` (`rustkube-rt` rejects those); the leaf itself is kept
    as named (a leaf symlink is not followed, so an atomic report replace
    still lands in the named directory), unless it is `.` / `..` / empty,
    which are resolved too."""
    joined = os.path.join(os.getcwd(), p)  # an absolute `p` is kept as is
    head, leaf = os.path.split(joined)
    if leaf in ("", os.curdir, os.pardir):
        return os.path.realpath(joined)
    return os.path.join(os.path.realpath(head), leaf)


def absolutize_paths(args: argparse.Namespace) -> argparse.Namespace:
    """R5 P1: resolves relative path arguments against the invocation
    directory before any server / inner real-runtime configuration is built
    from them (a relative `--work-dir` made the inner `--data-dir` relative).
    R6 P1: through `anchor_path` (filesystem `..` semantics, not lexical).
    A `--kubectl` without a separator is a PATH lookup and stays as is."""
    for name in PATH_ARGS:
        value = getattr(args, name, None)
        if value:
            setattr(args, name, anchor_path(value))
    kubectl = getattr(args, "kubectl", None)
    if kubectl and os.sep in kubectl:
        args.kubectl = anchor_path(kubectl)
    return args


def rt_result_problems(rc: int | None, result: dict[str, Any] | None) -> list[str]:
    """Why the inner real-runtime run did not pass: exit 0 and a result
    with exactly `RT_CHECKS`, in order, each with a detail, and no error."""
    problems = []
    if rc != 0:
        problems.append(f"real-runtime phase exited {rc}")
    if not isinstance(result, dict):
        return problems + ["real-runtime phase wrote no result"]
    if result.get("error"):
        problems.append(f"real-runtime phase failed: {result['error']}")
    checks = result.get("checks")
    if checks != list(RT_CHECKS):
        problems.append(f"real-runtime checks {checks} != {list(RT_CHECKS)}")
    details = result.get("details") if isinstance(result.get("details"), dict) else {}
    problems += [f"no detail for {c}" for c in RT_CHECKS if not details.get(c)]
    return problems


class RtCgroup:
    """The cgroup v2 base of the real-runtime phase (as in
    tools/first-pod-single-node): root creates `/sys/fs/cgroup/rk-np-gate-<pid>`;
    rootless uses the delegated `systemd-run --user --scope` run.sh re-executed
    in. The harness moves into `<base>/harness`, memory + pids (+ cpu) are
    delegated, and the server owns `<base>/rustkube/rk-managed-*`."""

    def __init__(self, isolation: str, root: Path = Path("/sys/fs/cgroup")) -> None:
        self.isolation = isolation
        self.root = root
        self.base: Path | None = None
        self.orig: Path | None = None
        self.torn_down = False

    @property
    def parent(self) -> Path:
        check(self.base is not None, "cgroup base not set up")
        return (self.base or self.root) / "rustkube"

    def setup(self, self_cgroup: str | None = None) -> None:
        check((self.root / "cgroup.controllers").exists(), f"cgroup v2 required at {self.root}")
        text = self_cgroup if self_cgroup is not None else Path("/proc/self/cgroup").read_text()
        rel = next((line[3:] for line in text.splitlines() if line.startswith("0::")), None)
        check(rel is not None, f"no cgroup v2 entry in /proc/self/cgroup: {text!r}")
        self.orig = self.root / (rel or "/").lstrip("/")
        if self.isolation == "root":
            base = self.root / f"rk-np-gate-{os.getpid()}"
            base.mkdir()
        else:
            check(os.environ.get("RK_NP_IN_SCOPE") == "1",
                  "rootless real-runtime phase must run inside the delegated `systemd-run --user --scope "
                  "-p Delegate=yes` that run.sh re-executes in (RK_NP_IN_SCOPE=1)")
            base = self.orig
        self.base = base
        (base / "harness").mkdir(exist_ok=True)
        (base / "harness" / "cgroup.procs").write_text(str(os.getpid()))
        for c in ("memory", "pids", "cpu"):
            with contextlib.suppress(OSError):
                (base / "cgroup.subtree_control").write_text(f"+{c}")
        ctl = (base / "cgroup.subtree_control").read_text().split()
        check("memory" in ctl and "pids" in ctl, f"cannot delegate memory+pids controllers under {base}")

    def teardown(self, errors: list[str]) -> None:
        """Idempotent: removes every cgroup below the base (deepest first,
        waiting for killed processes to leave), and in root mode moves the
        harness back and removes the base."""
        if self.torn_down or self.base is None:
            return
        self.torn_down = True
        base = self.base
        harness = base / "harness"
        deadline = time.monotonic() + 15
        left: list[Path] = []
        while True:
            left = sorted((d for d in base.rglob("*") if d.is_dir() and d != harness),
                          key=lambda d: len(d.parts), reverse=True)
            for d in left:
                with contextlib.suppress(OSError):
                    d.rmdir()
            left = [d for d in left if d.exists()]
            if not left or time.monotonic() > deadline:
                break
            time.sleep(0.1)
        errors += [f"leaked cgroup {d}" for d in left]
        if self.isolation == "root":
            try:
                if self.orig is not None:
                    (self.orig / "cgroup.procs").write_text(str(os.getpid()))
                harness.rmdir()
                base.rmdir()
            except OSError as e:
                errors.append(f"could not remove cgroup base {base}: {e}")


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
        # R5 P1: always absolute -- the inner real-runtime server derives its
        # `--volume-root` from `--data-dir`, and `rustkube-rt` rejects a relative one.
        # R6 P1: `..` follows the filesystem (`anchor_path`), never collapsed lexically.
        self.path = Path(anchor_path(tempfile.mkdtemp(prefix="rk-np-gate-") if path is None else path))
        # Rootless real-runtime runs: `unshare --user <map>` prefix that can
        # remove files the namespaced runtime created (as first-pod does).
        self.rm_fallback: list[str] | None = None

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
                if self.rm_fallback:
                    with contextlib.suppress(OSError, subprocess.SubprocessError):
                        subprocess.run([*self.rm_fallback, "rm", "-rf", "--", str(self.path)],
                                       capture_output=True, timeout=120)
                if self.path.exists():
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
        self.rt_cgroup: RtCgroup | None = None
        self.rm_fallback: list[str] | None = None
        self.teardown_errors: list[str] = []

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
        if self.rt_cgroup is not None:
            # The inner run (its unshare was killed above, --kill-child takes
            # its whole pid namespace down) leaves no cgroup behind.
            self.rt_cgroup.teardown(self.teardown_errors)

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

    # -- real-runtime TTY attach (R4 P1)

    def step_real_runtime_tty(self) -> None:
        """Runs the real-runtime TTY attach phase (`RtTtyGate`) in fresh
        namespaces under a cgroup base of this run and records its checks.
        R5 P1: the phase gets a fresh `rt-run-*` directory created by this
        run (0700) -- its data, sockets and scratch live there only, and the
        inner cleanup never reaches anything that already existed in an
        explicit `--work-dir` (e.g. a previous run's `rt/data`)."""
        plan = rt_plan(self.args)
        rt_dir = rt_run_dir(self.work)
        if plan["isolation"] != "root":
            self.rm_fallback = ["unshare", "--user", *userns_map(plan["isolation"])]
        cni_bin = prepare_cni(self.args, rt_dir)
        cg = RtCgroup(plan["isolation"])
        self.rt_cgroup = cg
        cg.setup()
        self.run_rt_inner(plan, rt_dir, cni_bin, cg.parent)

    def run_rt_inner(self, plan: dict[str, Any], rt_dir: Path, cni_bin: Path, cg_parent: Path) -> None:
        cfg = {"server_bin": str(Path(self.args.server_bin).resolve()), "bin_dir": str(plan["bin_dir"]),
               "kubectl": self.kubectl_bin, "busybox": plan["busybox"], "work": str(rt_dir),
               "cni_bin": str(cni_bin), "cg_parent": str(cg_parent), "isolation": plan["isolation"],
               "result": str(rt_dir / "result.json")}
        (rt_dir / "config.json").write_text(json.dumps(cfg, indent=1))
        argv = [plan["unshare"], *unshare_args(plan["isolation"]), sys.executable,
                str(Path(__file__).resolve()), "--rt-tty-inner", str(rt_dir / "config.json")]
        log(f"real-runtime TTY phase: {' '.join(argv)}")
        inner_log = rt_dir / "inner.log"
        with inner_log.open("wb") as fp:
            p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=fp, stderr=subprocess.STDOUT)
        self.children.append(p)
        try:
            rc: int | None = p.wait(timeout=RT_TIMEOUT)
        except subprocess.TimeoutExpired:
            rc = None
        result = None
        with contextlib.suppress(OSError, ValueError):
            result = json.loads((rt_dir / "result.json").read_text())
        problems = rt_result_problems(rc, result)
        if problems:
            tail = inner_log.read_text(errors="replace")[-6000:] if inner_log.exists() else ""
            log(f"real-runtime phase log tail:\n{tail}")
        check(rc is not None, f"real-runtime TTY phase did not finish within {RT_TIMEOUT:.0f}s")
        check(not problems, f"real-runtime TTY phase: {problems}")
        for c in RT_CHECKS:
            self.passed(c, str(result["details"][c]) if result else "")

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
            self.step_real_runtime_tty()
        except BaseException:
            tail = self.server_log.read_text(errors="replace")[-4000:] if self.server_log.exists() else ""
            log(f"server log tail:\n{tail}")
            raise
        finally:
            shielded(guard, self.cleanup)


class RtTtyGate(Gate):
    """The real-runtime TTY attach phase (R4 P1), run as `--rt-tty-inner`
    inside fresh net+mount+pid namespaces: the release server with
    `--spawn-runtime` (real `rustkube-anchor` + `rustkube-rt`), a `tty: true`
    Pod from a hermetic busybox image, and the real `kubectl attach -it` on a
    PTY of this harness that types input and resizes the terminal."""

    def __init__(self, cfg: dict[str, Any]) -> None:  # noqa: D107 -- no Gate.__init__: no host IP, no download
        self.cfg = cfg
        self.work = Path(cfg["work"])
        self.server_bin = cfg["server_bin"]
        self.bin_dir = Path(cfg["bin_dir"])
        self.kubectl_bin = cfg["kubectl"]
        self.cg_parent = Path(cfg["cg_parent"])
        self.kubeconfig = self.work / "admin.kubeconfig"
        self.server: subprocess.Popen[bytes] | None = None
        self.server_log = self.work / "server.log"
        self.checks: list[str] = []
        self.details: dict[str, str] = {}
        self.children: list[subprocess.Popen[str]] = []
        self.backend: Backend | None = None
        self.listeners: list[TlsListener] = []
        self.server_group_killed = False
        self.rt_cgroup: RtCgroup | None = None
        self.rm_fallback: list[str] | None = None
        self.teardown_errors: list[str] = []
        self.sessions: list[TtySession] = []
        self.registry: Any = None
        self.registry_port = 0
        self.image = ""
        self.marker = f"rk-np-tty-{secrets.token_hex(4)}"
        self.payload_pid: int | None = None
        self.pod_uid = ""
        self.tty_timeout = 60.0

    @property
    def data_dir(self) -> Path:
        return self.work / "data"

    def ns_setup(self) -> None:
        """Loopback up, a private sysfs for this netns (best effort, as in
        first-pod), and a private tmpfs `/run` for the short rt socket path."""
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True, capture_output=True, timeout=30)
        cgfs = self.work / ".cgroupfs"
        cgfs.mkdir(exist_ok=True)
        ok = all(subprocess.run(c, capture_output=True, timeout=30).returncode == 0 for c in (
            ["mount", "--rbind", "/sys/fs/cgroup", str(cgfs)],
            ["mount", "-t", "sysfs", "sysfs", "/sys"],
            ["mount", "--move", str(cgfs), "/sys/fs/cgroup"]))
        if not ok:
            log("note: could not remount /sys for the private netns (continuing with the host sysfs view)")
        subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "tmpfs", "/run"],
                       check=True, capture_output=True, timeout=30)
        RT_RUN_DIR.mkdir(mode=0o700)
        write_cni_conf(self.work / "cni" / "net.d", self.work / "cni" / "ipam")

    def start_registry(self) -> None:
        sys.path.insert(0, str(FIRST_POD_DIR))
        import oci_registry  # noqa: PLC0415

        image_dir = self.work / "image"
        oci_registry.build(Path(self.cfg["busybox"]), image_dir, "rustkube-np-gate")
        ready = self.work / "registry.ready"
        threading.Thread(target=oci_registry.serve, args=(image_dir, 0, ready), daemon=True).start()
        port = wait_until("local OCI registry", 15, lambda: ready.exists() and ready.read_text().strip(), 0.05)
        self.registry_port = int(port)
        self.image = f"127.0.0.1:{self.registry_port}/{oci_registry.REPO}:{oci_registry.TAG}"

    def server_cmd(self) -> list[str]:
        return rt_server_cmd(self.server_bin, self.data_dir, self.api_port, self.kubeconfig, self.bin_dir,
                             self.cg_parent, self.work / "cni" / "net.d", Path(self.cfg["cni_bin"]),
                             self.registry_port)

    def start_server(self) -> None:
        self.api_port = free_port()
        cmd = self.server_cmd()
        problems = rt_server_cmd_problems(cmd)
        check(not problems, f"real-runtime server command line: {problems}")
        log(f"starting {' '.join(cmd)}")
        with self.server_log.open("wb") as log_fp:
            self.server = subprocess.Popen(cmd, stdout=log_fp, stderr=subprocess.STDOUT, start_new_session=True)

        def ready() -> bool:
            check(self.server is not None and self.server.poll() is None, "server exited during start-up")
            if not self.kubeconfig.exists():
                return False
            return self.kubectl("get", "--raw", "/readyz", timeout=10).returncode == 0

        wait_until("API /readyz", 120, ready, 0.5)

        def node_ready() -> bool:
            r = self.kubectl("get", "node", RT_NODE_NAME, "-o", "json", timeout=10)
            if r.returncode != 0:
                return False
            conds = json.loads(r.stdout).get("status", {}).get("conditions", [])
            return any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)

        wait_until(f"Node {RT_NODE_NAME} Ready", 120, node_ready, 0.5)

        def runtime_ready() -> bool:
            problems = runtime_ready_problems(self.server_log.read_text(errors="replace"), self.cg_parent, live_comm)
            check(not problems, f"{problems}")
            return True

        wait_until("managed real runtime ready", 30, runtime_ready, 0.25)
        m = RUNTIME_READY_RE.search(self.server_log.read_text(errors="replace"))
        self.passed("rt-server-start", "release server --spawn-runtime (no --fake-runtime): Node Ready; "
                                       f"live rustkube-anchor + rustkube-rt, owned cgroup {m.group(3) if m else '?'}")

    def pod_manifest_tty(self) -> dict[str, Any]:
        return {
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": RT_POD, "namespace": NS},
            "spec": {"restartPolicy": "Never", "terminationGracePeriodSeconds": 1,
                     "containers": [{"name": "app", "image": self.image, "imagePullPolicy": "IfNotPresent",
                                     "command": ["/bin/sh", "-c", TTY_PAYLOAD, self.marker],
                                     "stdin": True, "tty": True}]},
        }

    def pod_status(self) -> dict[str, Any]:
        return json.loads(self.ok("get", "pod", RT_POD, "-o", "json"))

    def require_pod_running(self) -> None:
        pod = self.pod_status()
        cs = (pod.get("status", {}).get("containerStatuses") or [{}])[0]
        check(pod.get("status", {}).get("phase") == "Running" and "running" in cs.get("state", {})
              and cs.get("restartCount", 0) == 0, f"pod {RT_POD} not running: {pod.get('status')}")
        check(self.payload_pid is not None and live_comm(self.payload_pid) is not None,
              f"payload process {self.payload_pid} is gone")

    def step_pod(self) -> None:
        self.ok("create", "-f", "-", stdin=json.dumps(self.pod_manifest_tty()))

        def running() -> bool:
            pod = self.pod_status()
            cs = (pod.get("status", {}).get("containerStatuses") or [{}])[0]
            return pod.get("status", {}).get("phase") == "Running" and bool(cs.get("ready"))

        wait_until(f"pod {RT_POD} Running", 180, running, 0.5)
        self.pod_uid = self.pod_status()["metadata"]["uid"]
        pid = wait_until("payload process", 30, lambda: find_payload(proc_table(), self.marker), 0.1)
        self.payload_pid = pid
        st = os.stat(f"/proc/{pid}/fd/0")
        cgroup_text = Path(f"/proc/{pid}/cgroup").read_text()
        prefix = "/" + str(self.cg_parent.relative_to("/sys/fs/cgroup")) + "/rk-managed-"
        problems = payload_problems(cgroup_text, self.pod_uid, prefix, st.st_mode, st.st_rdev)
        check(not problems, f"tty payload: {problems}")
        self.passed("rt-tty-pod", f"tty: true, stdin: true pod Running from the local registry image; payload pid "
                                  f"{pid} in pod-{self.pod_uid} cgroup, stdin a PTY slave "
                                  f"({os.major(st.st_rdev)}:{os.minor(st.st_rdev)})")

    def host_winsize(self) -> tuple[int, int]:
        """The container PTY's size, read on the host side through the
        payload's stdin (`/proc/<pid>/fd/0`)."""
        try:
            fd = os.open(f"/proc/{self.payload_pid}/fd/0", os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
        except OSError as e:
            raise GateFailure(f"cannot open the payload's PTY: {e}") from e
        try:
            return get_winsize(fd)
        finally:
            os.close(fd)

    def step_tty_attach(self, mode: str) -> None:
        """Real `kubectl attach -it` over `mode` on a harness PTY: typed lines
        and the 43x132 -> 31x105 resize must reach the payload."""
        self.require_pod_running()
        initial, resized = RT_TTY_SIZES
        err = self.work / f"attach-{mode}.log"
        argv = [self.kubectl_bin, f"--kubeconfig={self.kubeconfig}", f"--cache-dir={self.work / 'kcache'}",
                "-v=7", "attach", "-it", RT_POD, "-c", "app"]
        env = {**os.environ, "HOME": str(self.work), **self.remote_command_env(mode)}
        sess = TtySession(argv, env, initial, err)
        self.sessions.append(sess)
        try:
            typed = drive_tty_session(sess, initial, resized, f"{mode[:2]}{secrets.token_hex(3)}",
                                      timeout=self.tty_timeout)
            host = self.host_winsize()
            transcript = sess.transcript()
        finally:
            sess.close()
        problems = tty_session_problems(transcript, typed, initial, resized)
        if host != resized:
            problems.append(f"container PTY (host TIOCGWINSZ) is {host[0]}x{host[1]}, want {resized[0]}x{resized[1]}")
        problems += transport_problems(err.read_text(errors="replace"), mode, "attach")
        check(not problems, f"tty attach ({mode}): {problems}; transcript tail {transcript[-400:]!r}")
        replies = tty_replies(transcript)
        self.passed(f"rt-tty-attach-{mode}", f"kubectl attach -it over {mode} only: {len(replies)} typed lines "
                                             f"echoed by the payload; PTY {initial[0]}x{initial[1]} -> resized "
                                             f"{resized[0]}x{resized[1]} seen by `stty size` in the container and "
                                             "by host TIOCGWINSZ")

    def stop_server(self) -> None:
        check(self.server is not None, "server never started")
        if self.server is not None:
            stop_process(self.server, "real-runtime server", group=True)
        with contextlib.suppress(ChildProcessError):
            while os.waitpid(-1, os.WNOHANG)[0] > 0:  # pid 1 of the namespace: reap orphans
                pass

        def nothing_left() -> bool:
            cgroups = [str(d) for d in self.cg_parent.rglob("*") if d.is_dir()] if self.cg_parent.exists() else []
            problems = leftover_problems(proc_table(), self.marker,
                                         mounts_under(Path("/proc/self/mountinfo").read_text(),
                                                      [self.data_dir, RT_RUN_DIR]), cgroups)
            check(not problems, f"{problems}")
            return True

        wait_until("real runtime fully torn down", 30, nothing_left, 0.25)
        self.passed("rt-sigterm-exit-0", "SIGTERM: real-runtime server exited 0 with no rustkube-anchor/-rt/-launch, "
                                         "payload, mount or cgroup left")

    def cleanup(self) -> None:
        for sess in self.sessions:
            sess.close()
        super().cleanup()

    def run(self, guard: SignalGuard | None = None) -> None:
        try:
            self.ns_setup()
            self.start_registry()
            self.start_server()
            self.step_pod()
            for mode in MODES:
                self.step_tty_attach(mode)
            self.stop_server()
        except BaseException:
            tail = self.server_log.read_text(errors="replace")[-4000:] if self.server_log.exists() else ""
            log(f"real-runtime server log tail:\n{tail}")
            raise
        finally:
            self.cleanup()


def rt_inner_main(config: Path) -> int:
    """`--rt-tty-inner`: pid 1 of the fresh namespaces; writes the result
    the outer gate verifies (`rt_result_problems`)."""
    cfg = json.loads(config.read_text())
    gate = RtTtyGate(cfg)
    error: str | None = None
    try:
        gate.run()
    except Exception as e:  # noqa: BLE001 -- reported through the result file
        error = f"{type(e).__name__}: {e}"
        log("real-runtime phase failed:\n" + "".join(traceback.format_exception(e)))
    if not mounts_under(Path("/proc/self/mountinfo").read_text(), [gate.data_dir]):
        shutil.rmtree(gate.data_dir, ignore_errors=True)  # namespaced files, removable only in here
    write_report_atomic(Path(cfg["result"]), {"checks": gate.checks, "details": gate.details, "error": error})
    return 0 if error is None else 1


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

    # ---------------------------------------- R4 P1 (Rule 5): signal vs PASS

    @staticmethod
    def passing_run(report: Path | None) -> tuple[GateRun, SignalGuard]:
        """A `GateRun` whose gate recorded every check (no server needed)."""
        guard = SignalGuard()
        args = argparse.Namespace(work_dir=None, report=str(report) if report else None)
        run = GateRun(args, guard)
        run.work = WorkDir(None)
        run.work.enter()
        run.gate = mock.Mock(checks=list(EXPECTED_CHECKS), details={c: "ok" for c in EXPECTED_CHECKS},
                             node_ip="127.0.0.1", teardown_errors=[], rm_fallback=None)
        run.execute = lambda: None  # type: ignore[method-assign]
        return run, guard

    class SignallingStdout(io.StringIO):
        """stdout that delivers SIGTERM to this process on the first write
        containing `trigger`."""

        def __init__(self, trigger: str | None) -> None:
            super().__init__()
            self.trigger = trigger

        def write(self, text: str) -> int:
            n = super().write(text)
            if self.trigger is not None and self.trigger in text:
                self.trigger = None
                os.kill(os.getpid(), signal.SIGTERM)
            return n

    def drive_with_signal(self, report: Path | None, stdout_trigger: str | None = None,
                          patches: tuple[Any, ...] = ()) -> tuple[int, str, SignalGuard, GateRun]:
        run, guard = self.passing_run(report)
        out = self.SignallingStdout(stdout_trigger)
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            with install_signal_handlers(guard):
                rc = drive(run, guard, time.monotonic())
        return rc, out.getvalue(), guard, run

    @staticmethod
    def first_call_signals(target: Any, name: str) -> Any:
        real = getattr(target, name)
        fired: list[bool] = []

        def hooked(*a: Any, **k: Any) -> Any:
            if not fired:
                fired.append(True)
                os.kill(os.getpid(), signal.SIGTERM)
            return real(*a, **k)

        return mock.patch.object(target, name, hooked)

    def assert_interrupted_fail(self, rc: int, out: str, report: Path | None, what: str) -> None:
        self.assertEqual(rc, 128 + signal.SIGTERM, f"{what}: {out}")
        lines = [line for line in out.splitlines() if line.startswith("apiserver-node-proxy gate:")]
        self.assertTrue(lines, f"{what}: no summary in {out!r}")
        self.assertTrue(lines[-1].startswith("apiserver-node-proxy gate: FAIL"), f"{what}: {lines}")
        self.assertIn("interrupted by SIGTERM", lines[-1], what)
        if report is not None:
            doc = json.loads(report.read_text())
            self.assertEqual((doc["verdict"], doc["exit_code"]), ("FAIL", 128 + signal.SIGTERM), what)
            self.assertIn("interrupted by SIGTERM", doc["summary"], what)
            self.assertEqual([p.name for p in report.parent.iterdir()], [report.name], f"{what}: temp file left")

    def test_sigterm_during_pass_report_is_never_a_pass(self) -> None:
        """R4 P1 (Astra's repro): SIGTERM delivered on the first JSON write of
        `GateRun.finish` -- and at every later step of publishing the PASS
        (temp-file fsync, rename, the details JSON on stdout, the PASS line)
        -- yields an interrupted FAIL report on disk, a FAIL summary and exit
        143, never `PASS` / 0. A stale PASS report from an earlier run is
        replaced."""
        cases: list[tuple[str, str | None, Callable[[], tuple[Any, ...]], bool]] = [
            ("first JSON write (report serialization)", None, lambda: (self.first_call_signals(json, "dumps"),), True),
            ("first JSON write (stdout, no --report)", None, lambda: (self.first_call_signals(json, "dumps"),), False),
            ("temp report fsync", None, lambda: (self.first_call_signals(os, "fsync"),), True),
            ("report rename", None, lambda: (self.first_call_signals(os, "replace"),), True),
            ("details JSON on stdout", '"checks"', lambda: (), True),
            ("PASS summary line", "PASS (", lambda: (), True),
        ]
        for what, trigger, patches, with_report in cases:
            with self.subTest(what), tempfile.TemporaryDirectory(prefix="rk-np-report-") as d:
                report = Path(d) / "report.json" if with_report else None
                if report is not None:
                    report.write_text(json.dumps({"verdict": "PASS", "exit_code": 0}))  # stale PASS
                rc, out, guard, run = self.drive_with_signal(report, trigger, patches())
                self.assertEqual(guard.received, signal.SIGTERM, what)
                self.assert_interrupted_fail(rc, out, report, what)
                if trigger != "PASS (":
                    self.assertNotIn("PASS (", out, what)
                self.assertFalse(run.work is not None and run.work.path.exists(), f"{what}: work dir leaked")

    def test_sigterm_after_finish_inside_the_shield_revokes_the_pass(self) -> None:
        """`shielded` swallows the interruption raised when its shield comes
        down after `finish` returned 0: `drive` must not return that 0."""
        with tempfile.TemporaryDirectory(prefix="rk-np-report-") as d:
            report = Path(d) / "report.json"
            run, guard = self.passing_run(report)
            real_finish = run.finish
            calls: list[int] = []

            def finish_then_signal(started: float) -> int:
                rc = real_finish(started)
                calls.append(rc)
                if len(calls) == 1:
                    os.kill(os.getpid(), signal.SIGTERM)  # deferred: lands as the shield comes down
                return rc

            run.finish = finish_then_signal  # type: ignore[method-assign]
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                with install_signal_handlers(guard):
                    rc = drive(run, guard, time.monotonic())
            self.assertEqual(calls[0], 0)
            self.assert_interrupted_fail(rc, out.getvalue(), report, "signal after finish")

    def test_unsignalled_pass_and_ordinary_failure_reports(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-np-report-") as d:
            report = Path(d) / "sub" / "report.json"
            rc, out, guard, _ = self.drive_with_signal(report)
            self.assertIsNone(guard.received)
            self.assertEqual(rc, 0, out)
            self.assertIn(f"apiserver-node-proxy gate: PASS ({len(EXPECTED_CHECKS)} checks", out)
            doc = json.loads(report.read_text())
            self.assertEqual((doc["verdict"], doc["exit_code"], sorted(doc["checks"])),
                             ("PASS", 0, sorted(EXPECTED_CHECKS)))
            # A run without the real-runtime checks is an incomplete FAIL.
            run, guard = self.passing_run(report)
            run.gate.checks = [c for c in EXPECTED_CHECKS if c not in RT_CHECKS]
            with contextlib.redirect_stdout(io.StringIO()) as o:
                self.assertEqual(drive(run, guard, time.monotonic()), 1)
            self.assertIn("check rt-tty-attach-websocket missing", o.getvalue())
            self.assertEqual(json.loads(report.read_text())["verdict"], "FAIL")
            # Teardown leaks (e.g. a cgroup) fail an otherwise complete run.
            run, guard = self.passing_run(report)
            run.gate.teardown_errors = ["leaked cgroup /sys/fs/cgroup/x"]
            with contextlib.redirect_stdout(io.StringIO()) as o:
                self.assertEqual(drive(run, guard, time.monotonic()), 1)
            self.assertIn("teardown", o.getvalue())

    # ------------------------------ R4 P1 (Rule 4): real-runtime TTY attach

    def test_real_runtime_checks_are_required(self) -> None:
        self.assertTrue(set(RT_CHECKS) <= set(EXPECTED_CHECKS))
        self.assertEqual([c for c in RT_CHECKS if c.startswith("rt-tty-attach-")],
                         [f"rt-tty-attach-{m}" for m in MODES])
        fake_only = [c for c in EXPECTED_CHECKS if c not in RT_CHECKS]
        self.assertEqual(verdict_problems(fake_only), [f"check {c} missing" for c in RT_CHECKS])

    def test_tty_session_verdict(self) -> None:
        init, new = RT_TTY_SIZES
        typed = [("a0", "initial"), ("a1", "initial"), ("b0", "resized"), ("b1", "resized")]
        good = ("a0\r\nRK-GOT[a0] size=0 0\r\nRK-GOT[a1] size=43 132\r\n"
                "RK-GOT[b0] size=43 132\r\nRK-GOT[b1] size=31 105\r\n")
        self.assertEqual(tty_replies(good)[-1], ("b1", (31, 105)))
        self.assertEqual(tty_session_problems(good, typed, init, new), [])
        # The resize never reached the payload (wrong size).
        stuck = good.replace("RK-GOT[b1] size=31 105", "RK-GOT[b1] size=43 132")
        self.assertEqual(tty_session_problems(stuck, typed, init, new),
                         ["no line typed after the resize came back with the new size 31x105"])
        wrong = good.replace("RK-GOT[b1] size=31 105", "RK-GOT[b1] size=24 80")
        self.assertIn("no line typed after the resize came back with the new size 31x105",
                      tty_session_problems(wrong, typed, init, new))
        # The initial terminal size never arrived.
        self.assertIn("no line typed before the resize came back with the initial size 43x132",
                      tty_session_problems(good.replace("size=43 132", "size=24 80"), typed, init, new))
        # Typed input missing / mangled: nothing (or something else) echoed.
        self.assertEqual(tty_session_problems("b1\r\n", typed, init, new)[0], "the payload echoed no typed input")
        mangled = good.replace("RK-GOT[b1]", "RK-GOT[B1]")
        self.assertIn("the payload echoed 'B1', which was never typed (input lost or mangled)",
                      tty_session_problems(mangled, typed, init, new))
        # A size that reverts after the resize was seen, and duplicated input.
        flap = good + "RK-GOT[b0] size=43 132\r\n"
        problems = tty_session_problems(flap, typed, init, new)
        self.assertIn("'b0' echoed 2 times", problems)
        self.assertIn("after the resize reached the payload, 'b0' saw 43x132", problems)

    @staticmethod
    def fake_attach_client(helper: Path) -> Path:
        """A stand-in for `kubectl -v=7 attach -it` + the container payload:
        logs the upgrade request kubectl would (per transport), then answers
        every line of its terminal with `RK-GOT[<line>] size=<rows> <cols>`
        of that terminal. FAKE_TTY=stuck ignores resizes, =drop loses input,
        =exit dies at once."""
        script = helper / "fake-kubectl"
        script.write_text(
            f"#!{sys.executable}\n"
            "import fcntl, os, struct, sys, termios\n"
            "behaviour = os.environ.get('FAKE_TTY', 'ok')\n"
            "if behaviour == 'exit':\n"
            "    sys.exit(7)\n"
            "ws = os.environ.get('KUBECTL_REMOTE_COMMAND_WEBSOCKETS') == 'true'\n"
            "verb, hdr = ('GET', 'Sec-Websocket-Protocol: v5.channel.k8s.io') if ws else \\\n"
            "    ('POST', 'X-Stream-Protocol-Version: v5.channel.k8s.io')\n"
            "sys.stderr.write(f'I1206 round_trippers.go:527] \"Request\" verb=\"{verb}\" url=\"https://h/api/v1/'\n"
            "                 f'namespaces/default/pods/tty-echo/attach?container=app&stdin=true&stdout=true&tty=true\" '\n"
            "                 f'headers=<\\n\\t{hdr}\\n >\\nI1206 round_trippers.go:632] \"Response\" '\n"
            "                 f'status=\"101 Switching Protocols\" milliseconds=3\\n')\n"
            "sys.stderr.flush()\n"
            "while True:\n"
            "    line = sys.stdin.readline()\n"
            "    if not line:\n"
            "        break\n"
            "    tok = line.strip()\n"
            "    rows, cols = struct.unpack('HHHH', fcntl.ioctl(0, termios.TIOCGWINSZ, b'\\0' * 8))[:2]\n"
            "    if behaviour == 'stuck':\n"
            "        rows, cols = 43, 132\n"
            "    if behaviour == 'drop':\n"
            "        tok = 'lost'\n"
            "    print(f'RK-GOT[{tok}] size={rows} {cols}', flush=True)\n"
        )
        os.chmod(script, 0o700)
        return script

    def rt_gate_with_fake_kubectl(self, work: Path) -> RtTtyGate:
        gate = RtTtyGate({"work": str(work), "server_bin": "/nonexistent/rustkube-server-single",
                          "bin_dir": "/nonexistent", "kubectl": str(self.fake_attach_client(work)),
                          "cg_parent": "/sys/fs/cgroup/rk-np-gate-0/rustkube", "busybox": "/nonexistent",
                          "cni_bin": "/nonexistent", "result": str(work / "result.json")})
        gate.tty_timeout = 4.0
        gate.require_pod_running = lambda: None  # type: ignore[method-assign]
        # The fake payload's terminal is the session PTY itself.
        gate.host_winsize = lambda: get_winsize(gate.sessions[-1].master)  # type: ignore[method-assign]
        return gate

    @unittest.skipUnless(shutil.which("setsid"), "util-linux setsid not installed")
    def test_tty_attach_orchestration_types_input_and_resizes(self) -> None:
        """`RtTtyGate.step_tty_attach` end to end on a real PTY: the client
        starts at 43x132, typed lines come back, the TIOCSWINSZ resize to
        31x105 reaches the program behind the terminal, and the -v=7 log must
        show the requested transport."""
        with tempfile.TemporaryDirectory(prefix="rk-np-tty-") as d:
            gate = self.rt_gate_with_fake_kubectl(Path(d))
            for mode in MODES:
                gate.step_tty_attach(mode)
            self.assertEqual(gate.checks, ["rt-tty-attach-websocket", "rt-tty-attach-spdy"])
            self.assertIn("31x105", gate.details["rt-tty-attach-spdy"])
            self.assertFalse(any(s.alive() for s in gate.sessions))
            self.assertTrue(all(s.master == -1 for s in gate.sessions))

    @unittest.skipUnless(shutil.which("setsid"), "util-linux setsid not installed")
    def test_tty_attach_detects_ignored_resize_lost_input_and_wrong_transport(self) -> None:
        cases = (("stuck", "websocket", "with its PTY size 31x105"),
                 ("drop", "websocket", "with its PTY size 43x132"),
                 ("exit", "spdy", "terminal client exited (7)"))
        for behaviour, mode, want in cases:
            with self.subTest(behaviour), tempfile.TemporaryDirectory(prefix="rk-np-tty-") as d, \
                    mock.patch.dict(os.environ, {"FAKE_TTY": behaviour}):
                gate = self.rt_gate_with_fake_kubectl(Path(d))
                with self.assertRaises(GateFailure) as e:
                    gate.step_tty_attach(mode)
                self.assertIn(want, str(e.exception))
                self.assertEqual(gate.checks, [])
        # Right session, wrong transport: SPDY was requested, the log shows WebSocket.
        with tempfile.TemporaryDirectory(prefix="rk-np-tty-") as d:
            gate = self.rt_gate_with_fake_kubectl(Path(d))
            with mock.patch.object(Gate, "remote_command_env",
                                   staticmethod(lambda mode: {"KUBECTL_REMOTE_COMMAND_WEBSOCKETS": "true"})):
                with self.assertRaises(GateFailure) as e:
                    gate.step_tty_attach("spdy")
            self.assertIn("want exactly one POST spdy upgrade", str(e.exception))

    def test_real_runtime_server_never_uses_the_fake_runtime(self) -> None:
        gate = RtTtyGate({"work": "/w", "server_bin": "/bin/rss", "bin_dir": "/b", "kubectl": "k",
                          "cg_parent": "/sys/fs/cgroup/x/rustkube", "busybox": "/bb", "cni_bin": "/cni",
                          "result": "/w/r"})
        gate.api_port, gate.registry_port = 6443, 5000
        cmd = gate.server_cmd()
        self.assertEqual(rt_server_cmd_problems(cmd), [])
        self.assertNotIn("--fake-runtime", cmd)
        self.assertEqual(cmd[cmd.index("--rt-cgroup-parent") + 1], "/sys/fs/cgroup/x/rustkube")
        self.assertEqual(cmd[cmd.index("--runtime-socket") + 1], str(RT_RUN_DIR / "rt.sock"))
        self.assertIn("--fake-runtime is not allowed in the real-runtime TTY attach phase",
                      rt_server_cmd_problems([*cmd, "--fake-runtime"]))
        self.assertIn("--fake-runtime is not allowed in the real-runtime TTY attach phase",
                      rt_server_cmd_problems([*cmd, "--fake-runtime=true"]))
        self.assertIn("--spawn-runtime (real rustkube-anchor + rustkube-rt) missing",
                      rt_server_cmd_problems([a for a in cmd if a != "--spawn-runtime"]))
        # start_server refuses a fake-runtime command line before spawning anything.
        gate.server_cmd = lambda: [*cmd, "--fake-runtime"]  # type: ignore[method-assign]
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("spawned")), \
                mock.patch(f"{__name__}.free_port", return_value=1):
            with self.assertRaises(GateFailure) as e:
                gate.start_server()
        self.assertIn("--fake-runtime is not allowed", str(e.exception))
        pod = gate.pod_manifest_tty()["spec"]["containers"][0]
        self.assertEqual((pod["tty"], pod["stdin"]), (True, True))
        self.assertEqual(pod["command"][:3], ["/bin/sh", "-c", TTY_PAYLOAD])
        self.assertIn("stty size", TTY_PAYLOAD)

    def test_runtime_and_payload_evidence(self) -> None:
        cg = Path("/sys/fs/cgroup/rk-np-gate-9/rustkube")
        line = f"rustkube-server-single runtime ready: rustkube-anchor pid=11 rustkube-rt pid=12 cgroup={cg}/rk-managed-1-ab\n"
        comms = {11: "rustkube-anchor", 12: "rustkube-rt"}
        self.assertEqual(runtime_ready_problems(line, cg, comms.get), [])
        self.assertEqual(runtime_ready_problems("", cg, comms.get)[0][:31], "server log has no `runtime read")
        self.assertEqual(runtime_ready_problems(line, cg, {11: "rustkube-anchor"}.get),
                         ["rustkube-rt pid 12 is None, not a live rustkube-rt"])
        self.assertIn("is not an owned subtree", runtime_ready_problems(line.replace(str(cg), "/elsewhere"),
                                                                         cg, comms.get)[0])
        uid = "0f6c8a1e-1111-2222-3333-444455556666"
        prefix = "/rk-np-gate-9/rustkube/rk-managed-"
        cgt = f"0::{prefix}1-ab/pod-{uid}/ctr-app\n"
        pty = os.makedev(136, 3)
        self.assertEqual(payload_problems(cgt, uid, prefix, stat.S_IFCHR | 0o620, pty), [])
        self.assertEqual(len(payload_problems(cgt, "other-uid", prefix, stat.S_IFCHR | 0o620, pty)), 1)
        self.assertIn("outside the server-owned runtime subtree",
                      payload_problems(cgt.replace("rk-managed-1-ab", "x"), uid, prefix, stat.S_IFCHR, pty)[0])
        self.assertIn("not a PTY slave", payload_problems(cgt, uid, prefix, stat.S_IFIFO | 0o600, 0)[0])
        self.assertIn("not a PTY slave", payload_problems(cgt, uid, prefix, stat.S_IFCHR, os.makedev(1, 3))[0])

    def test_proc_scan_payload_and_leftovers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-np-proc-") as d:
            root = Path(d)

            def proc(pid: int, ppid: int, comm: str, argv: list[str], state: str = "S") -> None:
                (root / str(pid)).mkdir()
                (root / str(pid) / "stat").write_text(f"{pid} ({comm} x) {state} {ppid} 0 0\n")
                (root / str(pid) / "comm").write_text(comm + "\n")
                (root / str(pid) / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")

            proc(1, 0, "python3", ["python3", "gate"])
            proc(40, 1, "sh", ["/bin/sh", "-c", "script", "mark"])
            proc(41, 40, "sh", ["/bin/sh", "-c", "script", "mark"])  # its $(stty size) subshell
            proc(50, 1, "rustkube-rt", ["rustkube-rt"], "Z")
            (root / "self").mkdir()
            procs = proc_table(root)
            self.assertEqual(sorted(p["pid"] for p in procs), [1, 40, 41, 50])
            self.assertEqual(find_payload(procs, "mark"), 40)
            self.assertIsNone(find_payload(procs, "absent"))
            self.assertEqual(live_comm(40, root), "sh")
            self.assertIsNone(live_comm(50, root))  # zombie
            self.assertEqual(len(leftover_problems(procs, "mark", [], [])), 2)
            self.assertEqual(leftover_problems([p for p in procs if p["pid"] in (1, 50)], "mark", [], []), [])
        mi = ("1 0 0:1 / / rw - ext4 /dev/sda rw\n"
              "2 1 0:2 / /w/data/rootfs\\040x rw - overlay overlay rw\n"
              "3 1 0:3 / /run/rustkube/sandboxes/p rw - nsfs nsfs rw\n4 1 0:4 / /w/database rw - tmpfs t rw\n")
        self.assertEqual(mounts_under(mi, [Path("/w/data"), RT_RUN_DIR]),
                         ["/w/data/rootfs x", "/run/rustkube/sandboxes/p"])
        self.assertEqual(leftover_problems([], "m", ["/w/data/x"], ["/cg/rk-managed-1"]),
                         ["leaked mount /w/data/x", "leaked cgroup /cg/rk-managed-1"])

    def test_rt_plan_cni_isolation_and_result(self) -> None:
        self.assertEqual(unshare_args("root")[-1], "--kill-child")
        self.assertEqual(unshare_args("rootless-auto")[:3], ["--user", "--map-auto", "--map-root-user"])
        self.assertEqual(unshare_args("rootless-root")[:2], ["--user", "--map-root-user"])
        with self.assertRaises(GateFailure):
            unshare_args("none")
        self.assertEqual(userns_map("root"), [])
        with tempfile.TemporaryDirectory(prefix="rk-np-plan-") as d:
            w = Path(d)
            (w / "bin").mkdir()
            server = w / "bin" / "rustkube-server-single"
            for b in ("rustkube-server-single", *RT_BINS[:2]):
                (w / "bin" / b).write_text("#!/bin/sh\n")
                os.chmod(w / "bin" / b, 0o755)
            args = argparse.Namespace(server_bin=str(server), runtime_bin_dir=None, busybox=None, cni_tgz=None,
                                      cni_bin_dir=None, rt_isolation="root")
            with mock.patch.object(shutil, "which", return_value=None):
                with self.assertRaises(GateFailure) as e:
                    rt_plan(args)
            msg = str(e.exception)
            for want in ("never skipped", "rustkube-launch missing", "static busybox", "--cni-tgz",
                         "missing tool setsid"):
                self.assertIn(want, msg)
            (w / "bin" / "rustkube-launch").write_text("#!/bin/sh\n")
            os.chmod(w / "bin" / "rustkube-launch", 0o755)
            args.busybox, args.cni_bin_dir = str(server), str(w / "bin")
            plan = rt_plan(args)
            self.assertEqual((plan["bin_dir"], plan["isolation"]), (w / "bin", "root"))
            if os.geteuid() != 0:
                args.rt_isolation = "auto"
                with self.assertRaises(GateFailure) as e:
                    rt_plan(args)
                self.assertIn("not root", str(e.exception))
            # CNI: pinned archive re-verified, then extracted; mismatch and gaps fail.
            tgz = w / "cni.tgz"
            with tarfile.open(tgz, "w:gz") as tf:
                for name in ("bridge", "host-local", "loopback", "dhcp"):
                    data = b"#!/bin/sh\n"
                    ti = tarfile.TarInfo(f"./{name}")
                    ti.size, ti.mode = len(data), 0o755
                    tf.addfile(ti, io.BytesIO(data))
            digest = hashlib.sha256(tgz.read_bytes()).hexdigest()
            cargs = argparse.Namespace(cni_bin_dir=None, cni_tgz=str(tgz))
            out = prepare_cni(cargs, w / "rt", digest)
            self.assertEqual(sorted(p.name for p in out.iterdir()), ["bridge", "host-local", "loopback"])
            with self.assertRaises(GateFailure) as e:
                prepare_cni(cargs, w / "rt2")
            self.assertIn("sha256 mismatch", str(e.exception))
            with self.assertRaises(GateFailure):
                prepare_cni(argparse.Namespace(cni_bin_dir=str(w), cni_tgz=None), w / "rt3")
            write_cni_conf(w / "net.d", w / "ipam")
            conf = json.loads((w / "net.d" / "10-rk-np-gate.conflist").read_text())
            self.assertEqual(conf["plugins"][0]["ipam"]["dataDir"], str(w / "ipam"))
            # cgroup base: v2 required; rootless only inside run.sh's delegated scope.
            with self.assertRaises(GateFailure):
                RtCgroup("root", root=w).setup("0::/user.slice\n")
            (w / "cgroup.controllers").write_text("memory pids\n")
            with mock.patch.dict(os.environ, {"RK_NP_IN_SCOPE": ""}), self.assertRaises(GateFailure) as e:
                RtCgroup("rootless-auto", root=w).setup("0::/user.slice\n")
            self.assertIn("delegated", str(e.exception))
        full = {"checks": list(RT_CHECKS), "details": {c: "ok" for c in RT_CHECKS}, "error": None}
        self.assertEqual(rt_result_problems(0, full), [])
        self.assertEqual(rt_result_problems(1, None), ["real-runtime phase exited 1", "real-runtime phase wrote no result"])
        partial = {**full, "checks": list(RT_CHECKS[:2]), "error": "GateFailure: boom"}
        self.assertEqual(len(rt_result_problems(1, partial)), 3)
        self.assertEqual(rt_result_problems(0, {**full, "details": {}}), [f"no detail for {c}" for c in RT_CHECKS])

    def test_outer_runs_the_inner_phase_and_requires_its_result(self) -> None:
        """`Gate.run_rt_inner`: the namespaced re-invocation (`unshare ...
        <this script> --rt-tty-inner <config>`) gets a real-runtime config,
        and only a complete result records `RT_CHECKS`."""
        with tempfile.TemporaryDirectory(prefix="rk-np-outer-") as d:
            w = Path(d)
            shim = w / "unshare"
            shim.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "argv = sys.argv[1:]\n"
                "cfg_path = argv[argv.index('--rt-tty-inner') + 1]\n"
                "cfg = json.load(open(cfg_path))\n"
                "open(os.path.join(cfg['work'], 'argv.json'), 'w').write(json.dumps(argv))\n"
                "checks = ['rt-server-start', 'rt-tty-pod', 'rt-tty-attach-websocket', 'rt-tty-attach-spdy',\n"
                "          'rt-sigterm-exit-0']\n"
                "if os.environ.get('FAKE_INNER') == 'partial':\n"
                "    checks = checks[:3]\n"
                "json.dump({'checks': checks, 'details': {c: 'ok ' + c for c in checks}, 'error': None},\n"
                "          open(cfg['result'], 'w'))\n"
                "sys.exit(0)\n")
            os.chmod(shim, 0o700)
            gate = Gate.__new__(Gate)
            gate.args = argparse.Namespace(server_bin=str(w / "rss"))
            gate.work, gate.kubectl_bin, gate.children, gate.checks, gate.details = w, "kubectl", [], [], {}
            plan = {"unshare": str(shim), "isolation": "root", "bin_dir": w, "busybox": "/bb"}
            rt = w / "rt"
            rt.mkdir()
            with contextlib.redirect_stderr(io.StringIO()):
                gate.run_rt_inner(plan, rt, w / "cni", Path("/sys/fs/cgroup/rk-np-gate-1/rustkube"))
            self.assertEqual(gate.checks, list(RT_CHECKS))
            argv = json.loads((rt / "argv.json").read_text())
            self.assertEqual(argv[:len(unshare_args("root"))], unshare_args("root"))
            self.assertEqual(argv[-2], "--rt-tty-inner")
            cfg = json.loads((rt / "config.json").read_text())
            self.assertEqual((cfg["cg_parent"], cfg["isolation"]), ("/sys/fs/cgroup/rk-np-gate-1/rustkube", "root"))
            gate.checks = []
            with mock.patch.dict(os.environ, {"FAKE_INNER": "partial"}), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(GateFailure) as e:
                    gate.run_rt_inner(plan, rt, w / "cni", Path("/x"))
            self.assertIn("real-runtime checks", str(e.exception))
            self.assertEqual(gate.checks, [])

    def run_sh(self, env: dict[str, str], pre: Callable[[Path], None] | None = None,
               argv: Callable[[Path], list[str]] | None = None,
               ) -> tuple[subprocess.CompletedProcess[str], Path]:
        """Runs run.sh with stub binaries and `python3` / `systemd-run` shims
        that record their argv instead of running the gate (`pre(d)` runs
        first, e.g. to seed the report; `argv(d)` is appended to the CLI)."""
        d = Path(tempfile.mkdtemp(prefix="rk-np-runsh-"))
        self.addCleanup(shutil.rmtree, d, True)
        (d / "shims").mkdir()
        (d / "bin").mkdir()
        for name in ("python3", "systemd-run"):
            (d / "shims" / name).write_text(f"#!/bin/sh\nprintf '%s\\n' \"$@\" > {d}/{name}.argv\n")
            os.chmod(d / "shims" / name, 0o755)
        for b in ("rustkube-server-single", *RT_BINS):
            (d / "bin" / b).write_text("#!/bin/sh\n")
            os.chmod(d / "bin" / b, 0o755)
        base = {"PATH": f"{d / 'shims'}:{os.environ.get('PATH', '/usr/bin:/bin')}", "HOME": str(d),
                "RK_SERVER_BIN": str(d / "bin" / "rustkube-server-single"), "CNI_BIN_DIR": str(d / "cni"),
                "BUSYBOX": "/opt/busybox", "RK_NP_REPORT": str(d / "report.json"), "RK_NP_RT_ISOLATION": "root"}
        if pre is not None:
            pre(d)
        extra = argv(d) if argv is not None else []
        r = subprocess.run(["bash", str(SCRIPT_DIR / "run.sh"), "--work-dir", str(d / "w"), *extra],
                           capture_output=True, text=True, timeout=60, env={**base, **env}, cwd=d)
        return r, d

    def test_run_sh_wires_the_real_runtime_phase(self) -> None:
        r, d = self.run_sh({})
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = (d / "python3.argv").read_text().splitlines()
        self.assertTrue(argv[0].endswith("test_apiserver_node_proxy.py"))
        pairs = {argv[i]: argv[i + 1] for i in range(1, len(argv) - 1) if argv[i].startswith("--")}
        self.assertEqual(pairs["--server-bin"], str(d / "bin" / "rustkube-server-single"))
        self.assertEqual(pairs["--runtime-bin-dir"], str(d / "bin"))
        self.assertEqual(pairs["--cni-bin-dir"], str(d / "cni"))
        self.assertEqual(pairs["--busybox"], "/opt/busybox")
        self.assertEqual(pairs["--rt-isolation"], "root")
        self.assertEqual(pairs["--report"], str(d / "report.json"))
        self.assertEqual(argv[-2:], ["--work-dir", str(d / "w")])
        self.assertNotIn("--fake-runtime", argv)  # the harness adds it to the first server only
        text = (SCRIPT_DIR / "run.sh").read_text()
        self.assertIn("-p rustkube-server-single -p rustkube-anchor -p rustkube-rt", text)
        self.assertIn(f'CNI_PLUGINS_SHA256_AMD64="{CNI_PLUGINS_SHA256_AMD64}"', text)
        self.assertIn(f'CNI_PLUGINS_VERSION="{CNI_PLUGINS_VERSION}"', text)
        # Rootless: re-executed inside a delegated systemd --user scope first.
        r, d = self.run_sh({"RK_NP_RT_ISOLATION": "rootless-auto"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((d / "python3.argv").exists())
        scope = (d / "systemd-run.argv").read_text().splitlines()
        self.assertEqual(scope[:6], ["--user", "--scope", "--quiet", "--collect", "-p", "Delegate=yes"])
        self.assertIn("RK_NP_IN_SCOPE=1", scope)
        self.assertIn("RK_NP_RT_ISOLATION=rootless-auto", scope)
        r, d = self.run_sh({"RK_NP_RT_ISOLATION": "rootless-root", "RK_NP_IN_SCOPE": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("rootless-root", (d / "python3.argv").read_text().splitlines())
        # Never silently skipped: missing runtime binaries / bad isolation fail.
        r, d = self.run_sh({"RK_RT_BIN_DIR": "/nonexistent"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("missing real-runtime binary /nonexistent/rustkube-anchor", r.stderr)
        self.assertFalse((d / "python3.argv").exists())
        r, _ = self.run_sh({"RK_NP_RT_ISOLATION": "skip"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("want root, rootless-auto or rootless-root", r.stderr)

    @staticmethod
    def seed_pass(d: Path) -> None:
        (d / "report.json").write_text(json.dumps({"gate": "apiserver-node-proxy", "verdict": "PASS",
                                                   "exit_code": 0, "summary": "stale PASS"}))

    def assert_fail_report(self, d: Path, exit_code: int | None, error: str) -> dict[str, Any]:
        doc = json.loads((d / "report.json").read_text())
        self.assertEqual((doc["verdict"], doc["exit_code"], doc["gate"]), ("FAIL", exit_code, "apiserver-node-proxy"))
        self.assertIn(error, doc["error"])
        self.assertIn(error, doc["summary"])
        self.assertEqual([p.name for p in d.iterdir() if p.name.startswith(".report.json")], [])  # no temp left
        return doc

    def test_run_sh_prerequisite_failure_replaces_a_stale_pass_report(self) -> None:
        """R5 P1: the report is set up before any prerequisite is checked and
        every prerequisite failure publishes a FAIL there (a PASS of an
        earlier run never survives)."""
        r, d = self.run_sh({"RK_RT_BIN_DIR": "/nonexistent"}, self.seed_pass)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertFalse((d / "python3.argv").exists())
        self.assert_fail_report(d, 1, "missing real-runtime binary /nonexistent/rustkube-anchor")
        r, d = self.run_sh({"RK_NP_RT_ISOLATION": "skip"}, self.seed_pass)
        self.assertEqual(r.returncode, 1)
        self.assert_fail_report(d, 1, "want root, rootless-auto or rootless-root")
        r, d = self.run_sh({"RK_SERVER_BIN": "/nonexistent/rss"}, self.seed_pass)
        self.assertEqual(r.returncode, 1)
        self.assert_fail_report(d, 1, "server binary not found or not executable: /nonexistent/rss")
        # A failing command under `set -e` (not a `die`) also publishes a FAIL.
        r, d = self.run_sh({"CNI_BIN_DIR": "", "RK_NP_CACHE": "/dev/null/cache"}, self.seed_pass)
        self.assertNotEqual(r.returncode, 0)
        doc = json.loads((d / "report.json").read_text())
        self.assertEqual((doc["verdict"], doc["exit_code"]), ("FAIL", r.returncode))
        # Hostile characters in the reason still give valid JSON.
        odd = '/no"pe\\x\tdir'
        r, d = self.run_sh({"RK_RT_BIN_DIR": odd}, self.seed_pass)
        self.assertEqual(r.returncode, 1)
        self.assert_fail_report(d, 1, f"missing real-runtime binary {odd}/rustkube-anchor")
        # A relative RK_NP_REPORT is anchored at the invocation directory.
        r, d = self.run_sh({"RK_NP_REPORT": "rel-report.json", "RK_RT_BIN_DIR": "/nonexistent"})
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads((d / "rel-report.json").read_text())["verdict"], "FAIL")
        # The wrapper hands over to the harness with no PASS left behind, and
        # the rootless re-exec keeps the same report.
        r, d = self.run_sh({}, self.seed_pass)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_fail_report(d, None, "run in progress")
        r, d = self.run_sh({"RK_NP_RT_ISOLATION": "rootless-auto"}, self.seed_pass)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"RK_NP_REPORT={d / 'report.json'}", (d / "systemd-run.argv").read_text().splitlines())
        self.assert_fail_report(d, None, "run in progress")

    @staticmethod
    def symlinked_release(d: Path) -> None:
        """Astra R6 layout: `current -> release/bin`, so `current/..` is
        `release` on the filesystem (but `.` lexically)."""
        (d / "release" / "bin").mkdir(parents=True)
        (d / "current").symlink_to(Path("release") / "bin")

    def verdict_of(self, path: Path) -> str:
        return json.loads(path.read_text())["verdict"]

    def test_run_sh_cli_report_overrides_rk_np_report(self) -> None:
        """R6 P1 (Astra's repro): a CLI `--report` is the report from the
        first write on -- a prerequisite failure replaces its stale PASS (the
        RK_NP_REPORT one is untouched) -- as argparse picks it: `--report V`,
        `--report=V`, prefixes, last wins, nothing after `--`."""
        def seed(*names: str) -> Callable[[Path], None]:
            def pre(d: Path) -> None:
                self.seed_pass(d)
                for name in names:
                    (d / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(d / "report.json", d / name)
            return pre

        missing = {"RK_SERVER_BIN": "/nonexistent/rss"}
        r, d = self.run_sh(missing, seed("cli/report.json"), lambda d: ["--report", str(d / "cli" / "report.json")])
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertFalse((d / "python3.argv").exists())
        self.assert_fail_report(d / "cli", 1, "server binary not found or not executable: /nonexistent/rss")
        self.assertEqual(self.verdict_of(d / "report.json"), "PASS")  # RK_NP_REPORT not the report
        # `=` form, an argparse prefix, last occurrence wins; a relative one is anchored at $PWD.
        for form in (lambda d: ["--report", str(d / "a.json"), "--report=b.json"],
                     lambda d: ["--report=a.json", "--rep", "b.json"],
                     lambda d: ["--re=a.json", "--node-ip", "1.2.3.4", "--repo", str(d / "b.json")]):
            r, d = self.run_sh(missing, seed("a.json", "b.json"), form)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertEqual(json.loads((d / "b.json").read_text())["exit_code"], 1)
            self.assertEqual(self.verdict_of(d / "b.json"), "FAIL")
            self.assertEqual(self.verdict_of(d / "a.json"), "PASS")
            self.assertEqual(self.verdict_of(d / "report.json"), "PASS")
        # After `--` nothing is an option: RK_NP_REPORT stays the report.
        r, d = self.run_sh(missing, seed("a.json"), lambda d: ["--", "--report", "a.json"])
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(self.verdict_of(d / "report.json"), "FAIL")
        self.assertEqual(self.verdict_of(d / "a.json"), "PASS")
        # Handover: the harness and the rootless re-exec get the effective
        # report once, the in-progress FAIL already in it.
        r, d = self.run_sh({}, seed("cli.json"), lambda d: ["--report=cli.json", "--node-ip", "1.2.3.4"])
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = (d / "python3.argv").read_text().splitlines()
        self.assertEqual([a for a in argv if a.startswith("--re")], ["--report"])
        self.assertEqual(argv[argv.index("--report") + 1], str(d / "cli.json"))
        self.assertEqual(argv[-4:], ["--work-dir", str(d / "w"), "--node-ip", "1.2.3.4"])
        self.assertEqual(self.verdict_of(d / "cli.json"), "FAIL")
        self.assertEqual(self.verdict_of(d / "report.json"), "PASS")
        r, d = self.run_sh({"RK_NP_RT_ISOLATION": "rootless-auto"}, seed("cli.json"),
                           lambda d: ["--report", "cli.json"])
        self.assertEqual(r.returncode, 0, r.stderr)
        scope = (d / "systemd-run.argv").read_text().splitlines()
        self.assertIn(f"RK_NP_REPORT={d / 'cli.json'}", scope)
        self.assertNotIn("--report", scope)
        self.assertEqual(self.verdict_of(d / "cli.json"), "FAIL")
        # A relative `current/../report.json` follows the symlink (no lexical `..`).
        def layout(d: Path) -> None:
            self.symlinked_release(d)
            self.seed_pass(d)
            (d / "report.json").rename(d / "release" / "report.json")

        r, d = self.run_sh(missing, layout, lambda d: ["--report", "current/../report.json"])
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assert_fail_report(d / "release", 1, "server binary not found")
        self.assertFalse((d / "report.json").exists())
        r, d = self.run_sh({}, layout, lambda d: ["--report", "current/../report.json"])
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = (d / "python3.argv").read_text().splitlines()
        self.assertEqual(argv[argv.index("--report") + 1], f"{d}/current/../report.json")
        self.assertEqual(self.verdict_of(d / "release" / "report.json"), "FAIL")
        self.assertFalse((d / "report.json").exists())

    def test_run_sh_uses_cargo_target_dir_over_stale_checkout_target(self) -> None:
        """Blocker 5: when RK_SERVER_BIN is unset, run.sh must select the exact
        executables reported by `cargo build --message-format=json` (including
        under CARGO_TARGET_DIR and CARGO_BUILD_TARGET=<triple>), never stale
        binaries left in <repo>/target/release or <target>/release, and must
        fail closed if a required artifact is omitted."""
        def setup_repo(d: Path) -> None:
            repo = d / "repo"
            stale_rel = repo / "target" / "release"
            stale_rel.mkdir(parents=True)
            for b in ("rustkube-server-single", *RT_BINS):
                p = stale_rel / b
                p.write_text("#!/bin/sh\necho stale-checkout\n")
                os.chmod(p, 0o755)
            # Shim `git` so run.sh resolves repo_root to `d / "repo"`.
            git_shim = d / "shims" / "git"
            git_shim.write_text(f"#!/bin/sh\nprintf '%s\\n' '{repo}'\n")
            os.chmod(git_shim, 0o755)
            # Shim `cargo`: `build` writes fresh executables into the active
            # target/triple release dir and emits Cargo `--message-format=json`
            # compiler-artifact lines (including a null-executable lib entry).
            meta_target = d / "meta-target"
            cargo_shim = d / "shims" / "cargo"
            cargo_shim.write_text(
                "#!/bin/sh\n"
                "set -eu\n"
                'if [ "${1:-}" = "build" ]; then\n'
                f'  td="${{CARGO_TARGET_DIR:-{meta_target}}}"\n'
                '  case "$td" in /*) ;; *) td="$PWD/$td" ;; esac\n'
                '  if [ -n "${CARGO_BUILD_TARGET:-}" ]; then\n'
                '    out="$td/$CARGO_BUILD_TARGET/release"\n'
                "  else\n"
                '    out="$td/release"\n'
                "  fi\n"
                '  mkdir -p "$out"\n'
                '  printf \'{"reason":"compiler-artifact","target":{"kind":["lib"],"name":"rustkube_server_single"},"executable":null}\\n\'\n'
                '  for b in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do\n'
                '    if [ "${SHIM_OMIT_ARTIFACT:-}" = "$b" ]; then continue; fi\n'
                '    printf "#!/bin/sh\\necho fresh-%s\\n" "$b" > "$out/$b"\n'
                '    chmod 0755 "$out/$b"\n'
                '    printf \'{"reason":"compiler-artifact","target":{"kind":["bin"],"name":"%s"},"executable":"%s"}\\n\' "$b" "$out/$b"\n'
                "  done\n"
                '  printf \'{"reason":"build-finished","success":true}\\n\'\n'
                "  exit 0\n"
                "fi\n"
                "exit 1\n"
            )
            os.chmod(cargo_shim, 0o755)

        # 1. Absolute CARGO_TARGET_DIR overrides stale <repo>/target/release.
        abs_td = Path(tempfile.mkdtemp(prefix="rk-np-ext-target-"))
        self.addCleanup(shutil.rmtree, abs_td, True)
        r, d = self.run_sh(
            {"RK_SERVER_BIN": "", "CARGO_TARGET_DIR": str(abs_td)},
            setup_repo,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = (d / "python3.argv").read_text().splitlines()
        pairs = {argv[i]: argv[i + 1] for i in range(1, len(argv) - 1) if argv[i].startswith("--")}
        self.assertEqual(pairs["--server-bin"], str(abs_td / "release" / "rustkube-server-single"))
        self.assertEqual(pairs["--runtime-bin-dir"], str(abs_td / "release"))

        # 2. Relative CARGO_TARGET_DIR resolves relative to repo_root (where cargo build runs).
        r, d = self.run_sh(
            {"RK_SERVER_BIN": "", "CARGO_TARGET_DIR": "rel-target"},
            setup_repo,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = (d / "python3.argv").read_text().splitlines()
        pairs = {argv[i]: argv[i + 1] for i in range(1, len(argv) - 1) if argv[i].startswith("--")}
        self.assertEqual(
            pairs["--server-bin"],
            str(d / "repo" / "rel-target" / "release" / "rustkube-server-single"),
        )
        self.assertEqual(pairs["--runtime-bin-dir"], str(d / "repo" / "rel-target" / "release"))

        # 3. Unset CARGO_TARGET_DIR uses cargo build's emitted artifact paths (no checkout fallback).
        r, d = self.run_sh({"RK_SERVER_BIN": ""}, setup_repo)
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = (d / "python3.argv").read_text().splitlines()
        pairs = {argv[i]: argv[i + 1] for i in range(1, len(argv) - 1) if argv[i].startswith("--")}
        self.assertEqual(
            pairs["--server-bin"],
            str(d / "meta-target" / "release" / "rustkube-server-single"),
        )
        self.assertEqual(pairs["--runtime-bin-dir"], str(d / "meta-target" / "release"))

    def test_run_sh_selects_build_target_triple_artifacts_and_fails_closed(self) -> None:
        """Blocker 5 (R8): with CARGO_BUILD_TARGET set to a native triple,
        distinguishable OLD executables in <target>/release/ must NOT be
        selected over FRESH ones emitted into <target>/<triple>/release/, and
        missing required artifacts from cargo build JSON must fail closed."""
        def setup_repo(d: Path) -> None:
            repo = d / "repo"
            stale_rel = repo / "target" / "release"
            stale_rel.mkdir(parents=True)
            for b in ("rustkube-server-single", *RT_BINS):
                p = stale_rel / b
                p.write_text("#!/bin/sh\necho stale-checkout\n")
                os.chmod(p, 0o755)
            git_shim = d / "shims" / "git"
            git_shim.write_text(f"#!/bin/sh\nprintf '%s\\n' '{repo}'\n")
            os.chmod(git_shim, 0o755)
            cargo_shim = d / "shims" / "cargo"
            cargo_shim.write_text(
                "#!/bin/sh\n"
                "set -eu\n"
                'if [ "${1:-}" = "build" ]; then\n'
                '  td="${CARGO_TARGET_DIR:-$PWD/target}"\n'
                '  case "$td" in /*) ;; *) td="$PWD/$td" ;; esac\n'
                '  if [ -n "${CARGO_BUILD_TARGET:-}" ]; then\n'
                '    out="$td/$CARGO_BUILD_TARGET/release"\n'
                "  else\n"
                '    out="$td/release"\n'
                "  fi\n"
                '  mkdir -p "$out"\n'
                '  printf \'{"reason":"compiler-artifact","target":{"kind":["lib"],"name":"rustkube_server_single"},"executable":null}\\n\'\n'
                '  for b in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do\n'
                '    if [ "${SHIM_OMIT_ARTIFACT:-}" = "$b" ]; then continue; fi\n'
                '    printf "#!/bin/sh\\necho fresh-%s\\n" "$b" > "$out/$b"\n'
                '    chmod 0755 "$out/$b"\n'
                '    printf \'{"reason":"compiler-artifact","target":{"kind":["bin"],"name":"%s"},"executable":"%s"}\\n\' "$b" "$out/$b"\n'
                "  done\n"
                '  printf \'{"reason":"build-finished","success":true}\\n\'\n'
                "  exit 0\n"
                "fi\n"
                "exit 1\n"
            )
            os.chmod(cargo_shim, 0o755)

        triple = "x86_64-unknown-linux-gnu"
        triple_td = Path(tempfile.mkdtemp(prefix="rk-np-triple-target-"))
        self.addCleanup(shutil.rmtree, triple_td, True)
        old_rel = triple_td / "release"
        old_rel.mkdir(parents=True)
        for b in ("rustkube-server-single", *RT_BINS):
            p = old_rel / b
            p.write_text("#!/bin/sh\necho OLD-BINARY\n")
            os.chmod(p, 0o755)
        r, d = self.run_sh(
            {
                "RK_SERVER_BIN": "",
                "CARGO_TARGET_DIR": str(triple_td),
                "CARGO_BUILD_TARGET": triple,
            },
            setup_repo,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = (d / "python3.argv").read_text().splitlines()
        pairs = {argv[i]: argv[i + 1] for i in range(1, len(argv) - 1) if argv[i].startswith("--")}
        fresh_dir = triple_td / triple / "release"
        self.assertEqual(pairs["--server-bin"], str(fresh_dir / "rustkube-server-single"))
        self.assertEqual(pairs["--runtime-bin-dir"], str(fresh_dir))
        self.assertIn("fresh-rustkube-server-single", Path(pairs["--server-bin"]).read_text())
        for b in RT_BINS:
            self.assertIn(f"fresh-{b}", (Path(pairs["--runtime-bin-dir"]) / b).read_text())

        # Missing required artifact in cargo build JSON must fail closed.
        r, d = self.run_sh(
            {
                "RK_SERVER_BIN": "",
                "CARGO_TARGET_DIR": str(triple_td),
                "CARGO_BUILD_TARGET": triple,
                "SHIM_OMIT_ARTIFACT": "rustkube-launch",
            },
            setup_repo,
        )
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertFalse((d / "python3.argv").exists())
        self.assert_fail_report(d, 1, "rustkube-launch")

    def test_relative_paths_follow_symlinks_before_dotdot(self) -> None:
        """R6 P1 (Astra's repro): `os.path.abspath` collapsed `current/..`
        to `.`; with `current -> release/bin` the gate must write the FAIL of
        a missing client to `release/report.json` (replacing its PASS) and use
        `release/work`, creating neither `./report.json` nor `./work`."""
        d = Path(os.path.realpath(tempfile.mkdtemp(prefix="rk-np-dotdot-")))
        self.addCleanup(shutil.rmtree, d, True)
        self.symlinked_release(d)
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(d)
        rel = d / "release"
        self.assertEqual(anchor_path("current/../report.json"), str(rel / "report.json"))
        self.assertEqual(anchor_path("current/.."), str(rel))
        self.assertEqual(anchor_path("current/../x/../work"), str(rel / "work"))  # `x` missing: lexical past it
        self.assertEqual(anchor_path("current"), str(d / "current"))  # leaf symlink kept as named
        self.assertEqual(anchor_path("./current/./rss"), str(rel / "bin" / "rss"))
        self.assertEqual(anchor_path(str(d / "current" / ".." / "r.json")), str(rel / "r.json"))
        _, args = parse_args(["--report", "current/../report.json", "--work-dir", "current/../work",
                              "--server-bin", "current/rss", "--kubectl", "current/../kubectl"])
        self.assertEqual((args.report, args.work_dir), (str(rel / "report.json"), str(rel / "work")))
        self.assertEqual((args.server_bin, args.kubectl), (str(rel / "bin" / "rss"), str(rel / "kubectl")))
        work = WorkDir("current/../wd").enter()
        self.assertEqual(work, rel / "wd")
        self.assertFalse((d / "wd").exists())
        self.assertEqual(WorkDir("current/..").path, rel)
        # The gate end to end (missing kubectl client), as Astra ran it.
        (rel / "report.json").write_text(json.dumps({"gate": "apiserver-node-proxy", "verdict": "PASS",
                                                     "exit_code": 0, "summary": "stale PASS"}))
        r = subprocess.run([sys.executable, *["-O"] * sys.flags.optimize, str(SCRIPT_DIR / Path(__file__).name),
                            "--server-bin", "current/rss", "--kubectl", str(d / "missing" / "kubectl"),
                            "--node-ip", "127.0.0.1", "--report", "current/../report.json",
                            "--work-dir", "current/../work"],
                           capture_output=True, text=True, timeout=120, cwd=d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        doc = json.loads((rel / "report.json").read_text())
        self.assertEqual((doc["verdict"], doc["exit_code"]), ("FAIL", 1), doc)
        self.assertIn("kubectl", doc["summary"])
        self.assertFalse((d / "report.json").exists())
        self.assertFalse((d / "work").exists())
        self.assertTrue((rel / "work").is_dir())  # explicit --work-dir kept

    def test_relative_work_dir_gives_absolute_inner_paths(self) -> None:
        """R5 P1: a relative `--work-dir` (and the other path arguments) is
        made absolute before the inner configuration is built: the inner
        server gets an absolute `--data-dir` inside a fresh `rt-run-*` dir."""
        d = Path(tempfile.mkdtemp(prefix="rk-np-relwd-"))
        self.addCleanup(shutil.rmtree, d, True)
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(d)
        _, args = parse_args(["--server-bin", "bin/rss", "--work-dir", "gate-evidence", "--report", "r.json",
                              "--cni-bin-dir", "cni", "--cni-tgz", "c.tgz", "--runtime-bin-dir", "bin", "--busybox", "bb",
                              "--kubectl", "kubectl"])
        self.assertEqual(args.work_dir, str(d / "gate-evidence"))
        for name in PATH_ARGS:
            self.assertTrue(os.path.isabs(getattr(args, name)), name)
        self.assertEqual(args.kubectl, "kubectl")  # PATH lookup kept
        self.assertEqual(parse_args(["--kubectl", "k/kubectl"])[1].kubectl, str(d / "k" / "kubectl"))
        work = WorkDir("gate-evidence").enter()  # also absolute on its own
        self.assertEqual(work, d / "gate-evidence")
        cfg = self.outer_rt_phase(work, args, inner="pass")
        rt = Path(cfg["work"])
        for key in ("work", "server_bin", "bin_dir", "cni_bin", "result"):
            self.assertTrue(os.path.isabs(cfg[key]), f"{key}={cfg[key]}")
        self.assertEqual(rt.parent, d / "gate-evidence")
        self.assertTrue(rt.name.startswith("rt-run-"))
        inner = RtTtyGate(cfg)
        inner.api_port, inner.registry_port = 1, 2
        cmd = inner.server_cmd()
        data = cmd[cmd.index("--data-dir") + 1]
        self.assertTrue(os.path.isabs(data), data)
        self.assertEqual(data, str(rt / "data"))
        for flag in ("--kubeconfig", "--runtime-bin-dir", "--cni-conf-dir", "--cni-bin-dir"):
            self.assertTrue(os.path.isabs(cmd[cmd.index(flag) + 1]), flag)

    def outer_rt_phase(self, work: Path, args: argparse.Namespace, inner: str) -> dict[str, Any]:
        """Drives `Gate.step_real_runtime_tty` with the prerequisites stubbed
        and an `unshare` shim that pre-creates the inner data dir, then either
        fakes a passing inner run (`pass`) or runs the real `--rt-tty-inner`
        with an `ip` that fails, i.e. a failing inner gate (`fail`). Returns
        the inner config."""
        helper = Path(tempfile.mkdtemp(prefix="rk-np-rtshim-"))
        self.addCleanup(shutil.rmtree, helper, True)
        (helper / "ip").write_text("#!/bin/sh\nexit 1\n")
        os.chmod(helper / "ip", 0o755)
        shim = helper / "unshare"
        shim.write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, sys\n"
            "argv = sys.argv[1:]\n"
            "i = argv.index('--rt-tty-inner')\n"
            "cfg = json.load(open(argv[i + 1]))\n"
            "wal = pathlib.Path(cfg['work']) / 'data' / 'store' / 'wal'\n"
            "wal.parent.mkdir(parents=True)\n"
            "wal.write_text('this run')\n"
            f"if {inner!r} == 'fail':\n"
            "    os.execv(argv[i - 2], argv[i - 2:])\n"
            f"checks = {list(RT_CHECKS)!r}\n"
            "json.dump({'checks': checks, 'details': {c: 'ok' for c in checks}, 'error': None},\n"
            "          open(cfg['result'], 'w'))\n")
        os.chmod(shim, 0o755)
        (work / "cni").mkdir(exist_ok=True)
        gate = Gate.__new__(Gate)
        gate.args, gate.work, gate.kubectl_bin = args, work, "kubectl"
        gate.children, gate.checks, gate.details, gate.rm_fallback, gate.rt_cgroup = [], [], {}, None, None
        plan = {"unshare": str(shim), "isolation": "root", "bin_dir": Path(args.runtime_bin_dir or work),
                "busybox": "/bb"}
        cg = argparse.Namespace(parent=Path("/sys/fs/cgroup/rk-np-gate-test/rustkube"), setup=lambda: None)
        mod = sys.modules[__name__]
        with mock.patch.object(mod, "rt_plan", return_value=plan), \
                mock.patch.object(mod, "prepare_cni", return_value=work / "cni"), \
                mock.patch.object(mod, "RtCgroup", return_value=cg), \
                mock.patch.dict(os.environ, {"PATH": f"{helper}:{os.environ.get('PATH', '/usr/bin:/bin')}"}), \
                contextlib.redirect_stderr(io.StringIO()):
            if inner == "fail":
                with self.assertRaises(GateFailure) as e:
                    gate.step_real_runtime_tty()
                self.assertIn("real-runtime phase exited 1", str(e.exception))
            else:
                gate.step_real_runtime_tty()
                self.assertEqual(gate.checks, list(RT_CHECKS))
        runs = [p for p in work.iterdir() if p.name.startswith("rt-run-")]
        self.assertEqual(len(runs), 1, runs)
        return json.loads((runs[0] / "config.json").read_text())

    def test_failing_inner_run_never_touches_preexisting_work_dir_data(self) -> None:
        """R5 P1: with an explicit `--work-dir` holding a previous `rt/data`
        (and other files), a failing real-runtime phase cleans up only its
        own fresh 0700 `rt-run-*` dir; everything that existed survives."""
        d = Path(tempfile.mkdtemp(prefix="rk-np-keepwd-"))
        self.addCleanup(shutil.rmtree, d, True)
        work = WorkDir(str(d / "evidence")).enter()
        sentinel = work / "rt" / "data" / "store" / "wal"
        sentinel.parent.mkdir(parents=True)
        sentinel.write_text("pre-existing")
        (work / "rt" / "result.json").write_text("old result")
        (work / "notes").write_text("keep me")
        before = sorted(str(p.relative_to(work)) for p in work.rglob("*"))
        args = argparse.Namespace(server_bin=str(d / "rss"), runtime_bin_dir=str(d), work_dir=str(work))
        cfg = self.outer_rt_phase(work, args, inner="fail")
        rt = Path(cfg["work"])
        self.assertEqual(sentinel.read_text(), "pre-existing")
        self.assertEqual((work / "rt" / "result.json").read_text(), "old result")
        self.assertEqual((work / "notes").read_text(), "keep me")
        self.assertEqual(sorted(str(p.relative_to(work)) for p in work.rglob("*")
                                if not str(p.relative_to(work)).startswith(("rt-run-", "cni"))), before)
        self.assertEqual((rt.parent, stat.S_IMODE(rt.stat().st_mode)), (work, 0o700))
        self.assertFalse((rt / "data").exists(), "the failing inner run did not clean up its own data dir")
        result = json.loads((rt / "result.json").read_text())
        self.assertIn("CalledProcessError", result["error"])
        self.assertEqual(result["checks"], [])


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
        """Teardown + verdict + report, idempotent, run with signals deferred.
        R4 P1: a PASS is final only if no termination signal was recorded by
        the time it is committed -- a signal landing while the PASS report is
        serialized, written, fsynced, renamed or printed (or when the shield
        comes down) revokes it on the next call: the report is replaced by an
        interrupted FAIL and the result becomes `128 + signum`."""
        if self.result is None:
            self.result = self._verdict(started)
        if self.result == 0 and self.guard.received is not None:
            self.result = self._revoke_pass()
        return self.result

    def _done(self) -> int:
        return len(self.gate.checks) if self.gate is not None else 0

    def _verdict(self, started: float) -> int:
        removal: GateFailure | None = None
        if self.gate is not None:
            self.gate.cleanup()
        if self.work is not None:
            if self.gate is not None:
                self.work.rm_fallback = self.gate.rm_fallback
            try:
                self.work.remove()
            except GateFailure as e:
                removal = e
        done = self._done()
        teardown = list(self.gate.teardown_errors) if self.gate is not None else []
        extra = f"; {removal}" if removal is not None and self.error is not None else ""
        extra += f"; teardown: {teardown}" if teardown and (self.error is not None or removal is not None) else ""
        prefix = "apiserver-node-proxy gate: FAIL"
        if self.guard.received is not None:
            why = GateInterrupted(self.guard.received)
            return self._publish_fail(f"{prefix} after {done} checks: {why}{extra}", 128 + self.guard.received)
        if self.error is not None or removal is not None:
            return self._publish_fail(f"{prefix} after {done} checks: {self.error or removal}{extra}", 1)
        if teardown:
            return self._publish_fail(f"{prefix} after {done} checks: teardown: {teardown}", 1)
        if self.gate is None:
            return self._publish_fail(f"{prefix}, gate never initialized", 1)
        if problems := verdict_problems(self.gate.checks):
            return self._publish_fail(f"{prefix}, incomplete run: {problems}", 1)
        return self._publish_pass(started)

    def _report_doc(self, verdict: str, summary: str, exit_code: int) -> dict[str, Any]:
        gate = self.gate
        return {"gate": "apiserver-node-proxy", "verdict": verdict, "exit_code": exit_code, "summary": summary,
                "kubectl": KUBECTL_VERSION, "node_ip": getattr(gate, "node_ip", None),
                "checks": dict(gate.details) if gate is not None else {}}

    def _write_report(self, doc: dict[str, Any], unless_signalled: bool = False) -> bool:
        if not getattr(self.args, "report", None):
            return True
        proceed = (lambda: self.guard.received is None) if unless_signalled else None
        return write_report_atomic(Path(self.args.report), doc, proceed)

    def _publish_fail(self, summary: str, code: int) -> int:
        print(summary)
        try:
            self._write_report(self._report_doc("FAIL", summary, code))
        except OSError as e:
            print(f"apiserver-node-proxy gate: could not write report {self.args.report}: {e}")
        sys.stdout.flush()
        return code

    def _publish_pass(self, started: float) -> int:
        """Commits the PASS: report (abandoned before its rename if a signal
        arrived), then stdout. Returns 0; `finish` revokes it when a signal
        was recorded at any point up to the end of the shielded call."""
        gate = self.gate
        check(gate is not None, "no gate")
        if gate is None:
            return 1
        summary = (f"apiserver-node-proxy gate: PASS ({len(gate.checks)} checks, "
                   f"{time.monotonic() - started:.1f}s)")
        try:
            if not self._write_report(self._report_doc("PASS", summary, 0), unless_signalled=True):
                return 0  # signalled before the rename: no PASS on disk; `finish` revokes
        except OSError as e:
            return self._publish_fail(f"apiserver-node-proxy gate: FAIL, could not write report "
                                      f"{self.args.report}: {e}", 1)
        if self.guard.received is not None:
            return 0
        print(json.dumps({"kubectl": KUBECTL_VERSION, "node_ip": gate.node_ip, "checks": gate.details}, indent=1))
        if self.guard.received is not None:
            return 0
        print(summary)
        sys.stdout.flush()
        return 0

    def _revoke_pass(self) -> int:
        sig = self.guard.received or signal.SIGTERM
        summary = (f"apiserver-node-proxy gate: FAIL after {self._done()} checks: {GateInterrupted(sig)} "
                   "while the PASS report was being published")
        return self._publish_fail(summary, 128 + sig)


def drive(run: GateRun, guard: SignalGuard, started: float) -> int:
    """Runs the gate and its report. The one interruption may land anywhere --
    in the gate, at the edge of a teardown shield, just before `finish`, or
    while `finish` publishes a PASS -- and is caught here; `finish`
    (idempotent, signals deferred) always runs to completion and applies the
    recorded signal. A deferred signal swallowed by `shielded` after a
    successful `finish` never yields 0: `finish` runs again and revokes."""
    pending = True
    while True:
        try:
            if pending:
                pending = False
                run.execute()
            result = shielded(guard, lambda: run.finish(started))
            if result == 0 and guard.received is not None:
                continue
            return result
        except GateInterrupted as e:
            guard.note(e.signum)


def parse_args(argv: list[str] | None = None) -> tuple[argparse.ArgumentParser, argparse.Namespace]:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server-bin", help="release rustkube-server-single binary")
    ap.add_argument("--kubectl", help=f"kubectl {KUBECTL_VERSION} (default: the pinned skew-harness download)")
    ap.add_argument("--node-ip", help="node IP (default: this host's routable IPv4 address)")
    ap.add_argument("--work-dir", help="work directory (default: a fresh temp dir)")
    ap.add_argument("--report", help="JSON verdict report, replaced atomically (never a PASS once signalled)")
    ap.add_argument("--runtime-bin-dir", help="dir of rustkube-anchor/-rt/-launch for the real-runtime TTY phase "
                                              "(default: the --server-bin dir)")
    ap.add_argument("--busybox", help="static busybox for the hermetic tty pod image (default: busybox on PATH)")
    ap.add_argument("--cni-tgz", help=f"pinned containernetworking/plugins {CNI_PLUGINS_VERSION} amd64 archive "
                                      "(sha256-verified)")
    ap.add_argument("--cni-bin-dir", help="explicit (unverified) CNI plugin dir instead of --cni-tgz")
    ap.add_argument("--rt-isolation", choices=("auto", *ISOLATIONS), default="auto",
                    help="namespaces of the real-runtime phase (auto: root if uid 0; run.sh detects rootless)")
    ap.add_argument("--rt-tty-inner", help=argparse.SUPPRESS)
    ap.add_argument("--self-test", action="store_true", help="run the offline unit tests and exit")
    return ap, absolutize_paths(ap.parse_args(argv))


def main(argv: list[str] | None = None) -> int:
    ap, args = parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
        ok = unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()
        print(f"apiserver-node-proxy self-test: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    if args.rt_tty_inner:
        return rt_inner_main(Path(args.rt_tty_inner))
    if not args.server_bin:
        ap.error("--server-bin is required")
    started = time.monotonic()
    guard = SignalGuard()
    run = GateRun(args, guard)
    with install_signal_handlers(guard):
        return drive(run, guard, started)


if __name__ == "__main__":
    sys.exit(main())
