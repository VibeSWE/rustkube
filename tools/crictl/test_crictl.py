#!/usr/bin/env python3
"""RustKube Phase-3 build-graph release-gate harness `test-crictl`.

Verifies unmodified upstream `crictl` (`version`, `pods`, `ps`, `logs`, `exec`,
`images`, `inspect`, `stats`) against a RustKube node running the opt-in delegated `cri:<socket>` backend
(`crates/rustkube-cri-client`), proves the native `rustkube-rt` runtime exposes
NO CRI server facade by design, and verifies the documented `rustkube ctl`
native-runtime inspection equivalent (`pods`, `ps`, `logs`, `exec`).

Design invariants:
  - Pure Python 3 standard library (zero third-party deps, zero cargo/gboat).
  - ZERO bare `assert` statements: all runtime and test checks use explicit
    conditionals (`expect(...)`) so `-O0`, `-O1` (`python3 -O`), and `-O2`
    (`python3 -OO`) execute identically.
  - Strict fail-closed validation: rejects empty/truncated/trailing-garbage JSON,
    wrong pod/sandbox UID or label attribution, stale pre-existing containers,
    missing RustKube labels, wrapper-masked non-zero exit codes, symlinked
    sockets or report outputs, and leaked test resources/process groups.
  - Upstream `cri-tools v1.34.0` `crictl exec` remote non-zero exits are
    accepted only as a clean CLI failure carrying the remote stdout/stderr
    payloads plus a diagnostic naming the exact remote exit status.
  - Strict mode never SKIPs: every probe in `REQUIRED_GATE_CHECKS` (including
    native `rustkube ctl` logs/exec against a named native target) must PASS,
    otherwise the verdict is FAIL with a non-zero exit.
  - SIGINT/SIGTERM during teardown is recorded (never raised out of
    `finally`); the final `INTERRUPTED` report atomically replaces any prior
    report and the process exits `130`/`143`.
  - API test pods carry a unique per-run label recorded BEFORE the create POST;
    teardown reconciles ambiguous creates by that label and accepts only an
    object-level `404 NotFound` naming the pod or a different non-empty UID
    as proof of deletion.
  - Kubeconfig resolution honors `current-context` (no index-0 guessing).
  - Process groups that survive SIGKILL stay owned, fail the run, and keep the
    workdir from being deleted.
  - Pinned SHA-256 staging into a private `0700` run directory held open by an
    `O_DIRECTORY|O_NOFOLLOW` descriptor under a verified trusted parent through
    staged execution and FD-anchored (`unlinkat`) removal;
    `--allow-system-crictl` is rejected in strict release-gate mode.
  - 100% hermetic `--self-test` mode using fake `crictl` and `rustkube`
    executables in a `TMPDIR` sandbox plus a comprehensive mutation-killing
    suite covering every validation guard and cleanup path.

Astra R2 hardening (each enforced by a regression test AND a harness mutant):
  - `crictl inspect` `status.createdAt` accepts upstream v1.34.0 RFC3339Nano.
  - Every `crictl` invocation gets `--config <harness-owned crictl.yaml>`
    (materialized via `openat` in the pinned workdir), never host config.
  - ONE report commit point: verdict build, temp write, `fsync`, pre-commit
    signal recheck, `os.replace`, and directory `fsync` all run with signals
    deferred; a pre-commit signal discards the temp and publishes INTERRUPTED,
    a post-commit signal is absorbed, a failed dir `fsync` unlinks the report.
  - Process-group leaders stay UNREAPED (`waitid(WNOWAIT)`) until every group
    signal and group-empty confirmation finished, so a PGID is never recycled.
  - FD-anchored deletion checks `mnt_id` (fdinfo, fail-closed) before
    descending and `fstat(fd).st_nlink == 0` after every `rmdir`.
  - Staged binaries execute via `/proc/self/fd/<fd>` of the SHA-256-verified
    inode (identity/size/mtime re-checked before every spawn).
  - Pending pod reconciliation adopts only the exact recorded `(ns, name)` with
    both labels, validates `PodList` strictly, settles ambiguous creates over a
    bounded window, and reports `unresolved_pods` instead of guessing.
  - Deletion proof requires a real `Status` NotFound/404 object.
  - Kubeconfig: unsupported user/cluster/context fields (`as`, `exec`,
    `auth-provider`, `proxy-url`, ...) and duplicate JSON keys are rejected.

Astra R3 hardening (each enforced by an `r4_*` regression test AND a harness
mutant `R4H*` that re-introduces the R3 defect):
  - The final report commit section (destination check, pending-signal
    check, `renameat`, directory `fsync`) runs with SIGINT/SIGTERM BLOCKED at
    the kernel level (`pthread_sigmask`); a signal pending at the check yields
    INTERRUPTED, one arriving after it is absorbed (exit == committed report).
  - A committed report whose directory `fsync` fails is retracted through the
    pinned parent FD (atomic FAIL replace, else unlink) only while it is still
    the committed `(st_dev, st_ino)`; an unretractable failure is reported as
    structured `publication_recovery` on stdout AND stderr with a non-zero
    exit. Consumers must require process exit 0 AND `counts_for_gate: true`.
  - `terminate_pgid` signals only an actively OWNED PGID (no-op once
    released); the timeout path kills WITHOUT reaping and reaps once, last,
    after the pipe drain.
  - Verified executables live in an anonymous `memfd_create` sealed with
    `F_SEAL_WRITE|SHRINK|GROW|SEAL` (checked via `F_GET_SEALS`) BEFORE the
    SHA-256 is re-verified; no writable on-disk staged copy exists.
  - A 2xx create response retires the pending pod only if it is exactly OUR
    `Pod` (namespace, name, non-empty str uid, gate + run labels).
  - Ambiguous creates settle over a window starting at teardown and are never
    certified absent unless the POST had a definitive server-side outcome.
  - `PodList` must be complete (empty `continue`) with well-formed items.
  - Deletion proof needs an object-level NotFound whose `details` name THIS
    pod (route-level 404s rejected) or a same-name replacement Pod.
  - Client cert and key resolve independently (inline/file mix supported);
    half-specified or doubly-specified credentials are rejected up front.
  - RFC3339 zone offsets are bounded to `00..23:00..59` before parsing.
"""

from __future__ import annotations

import argparse
import ast
import base64
import contextlib
import dataclasses
import datetime
import errno
import fcntl
import hashlib
import http.client
import io
import json
import os
import re
import secrets
import selectors
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

SCHEMA_VERSION = 1
GATE_ID = "test-crictl"

# Aligned with `crates/rustkube-cri-client/src/endpoint.rs` and `runtime.rs`.
HANDLER_PREFIX = "cri:"
UNIX_PREFIX = "unix://"
MAX_SOCKET_PATH = 107  # Linux sockaddr_un.sun_path limit minus NUL
DEFAULT_NATIVE_RUNTIME_SOCKET = "/run/rustkube/rt.sock"

LABEL_MANAGED = "io.rustkube.managed"
LABEL_POD_UID = "io.kubernetes.pod.uid"
LABEL_POD_NAME = "io.kubernetes.pod.name"
LABEL_POD_NAMESPACE = "io.kubernetes.pod.namespace"
LABEL_CONTAINER_NAME = "io.kubernetes.container.name"
LABEL_CONTAINER_ID = "io.rustkube.container-id"

ANNOTATION_HOST_NETWORK = "io.rustkube.host-network"
ANNOTATION_SHARE_PID = "io.rustkube.share-pid"
ANNOTATION_HOSTNAME = "io.rustkube.hostname"

NATIVE_CTL_SUBCOMMANDS = ("pods", "ps", "logs", "exec")

# Official upstream kubernetes-sigs/cri-tools release binary SHA-256 pins.
# Operators may also supply an explicit `--crictl-sha256 <64-hex>` pin for any
# audited crictl release binary.
PINNED_CRICTL_SHA256: dict[str, str] = {
    # Extracted `crictl` ELF SHA-256 pins can be registered here as releases
    # are qualified; `--crictl-sha256` provides an explicit verified pin.
}

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
# RFC3339 numeric zone offset: hours `00..23`, minutes `00..59` (Astra R3 P2:
# `+00:60` must be rejected BEFORE `datetime.fromisoformat`, which accepts it).
RFC3339_OFFSET_PATTERN = r"[+-](?:[01]\d|2[0-3]):[0-5]\d"
RFC3339_OFFSET_RE = re.compile(rf"^{RFC3339_OFFSET_PATTERN}$")
RFC3339_NANO_LINE_RE = re.compile(
    rf"^(\d{{4}}-\d{{2}}-\d{{2}}T\d{{2}}:\d{{2}}:\d{{2}}(?:\.\d{{1,9}})?(?:Z|{RFC3339_OFFSET_PATTERN})) (.*)$"
)
CRI_V1_API_RE = re.compile(r"^(?:v1(?:\.\d+)*|1\.\d+(?:\.\d+)*)$")

DEFAULT_EXPECTED_LOG_LINES = [
    "rk-crictl-stdout-line-1",
    "rk-crictl-stderr-line-2",
    "rk-crictl-stdout-line-3",
    "rk-crictl-stderr-line-4",
]
DEFAULT_EXEC_OUT_MARKER = "RK_CRICTL_EXEC_STDOUT_OK"
DEFAULT_EXEC_ERR_MARKER = "RK_CRICTL_EXEC_STDERR_OK"
DEFAULT_EXEC_FAIL_OUT = "RK_CRICTL_EXEC_FAIL_STDOUT"
DEFAULT_EXEC_FAIL_ERR = "RK_CRICTL_EXEC_FAIL_STDERR"
DEFAULT_EXEC_FAIL_CODE = 42
DEFAULT_TIMEOUT_S = 30.0


class Interrupted(BaseException):
    """Orderly cancellation raised on SIGINT / SIGTERM."""


class GateError(AssertionError):
    """Fail-closed release-gate validation error."""


def expect(cond: object, msg: object = "assertion failed") -> None:
    """Always-on check that cannot be stripped by `python3 -O` / `-OO`."""
    if not cond:
        raise GateError(str(msg))


def expect_eq(actual: object, expected: object, context: str) -> None:
    """Always-on equality check that cannot be stripped by `-O` / `-OO`."""
    if actual != expected:
        raise GateError(f"{context}: expected {expected!r}, got {actual!r}")


def expect_clean_failure(
    rc: int, context: str, stdout: str = "", stderr: str = ""
) -> None:
    """Require a clean non-zero exit (`0 < rc < 124`), rejecting success (`0`),
    harness timeout (`124`), and signal termination (`< 0` or `>= 128`)."""
    expect(
        0 < rc < 124,
        f"{context}: expected clean non-zero exit (0 < rc < 124), got rc={rc} "
        f"stdout={stdout!r} stderr={stderr!r}",
    )


def utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


# ---------------------------------------------------------------------------
# Endpoint, RuntimeClass handler spec, and Unix socket validation
# (Mirrors `crates/rustkube-cri-client/src/endpoint.rs` 1:1)
# ---------------------------------------------------------------------------


def is_dns_label(value: str) -> bool:
    """True for a DNS-1123 label (`[a-z0-9]([-a-z0-9]*[a-z0-9])?`, len <= 63)."""
    if not value or len(value) > 63:
        return False
    if not (value[0].isascii() and (value[0].islower() or value[0].isdigit())):
        return False
    if not (value[-1].isascii() and (value[-1].islower() or value[-1].isdigit())):
        return False
    for ch in value:
        if not (ch.isascii() and (ch.islower() or ch.isdigit() or ch == "-")):
            return False
    return True


def check_socket_path_lexical(path: str) -> None:
    """Lexical canonical-absolute-path check matching `endpoint::check_socket_path`."""
    expect(bool(path), "CRI socket path is empty")
    expect(path.startswith("/"), f"CRI socket path {path!r} is not absolute")
    encoded = path.encode("utf-8")
    expect(
        len(encoded) <= MAX_SOCKET_PATH,
        f"CRI socket path {path!r} exceeds {MAX_SOCKET_PATH} bytes (sun_path)",
    )
    for ch in path:
        if ord(ch) < 32 or ord(ch) == 127 or unicodedata.category(ch) == "Cc":
            raise GateError(f"CRI socket path {path!r} contains a control character")
    expect(path != "/", 'CRI socket path "/" is a directory')
    expect(not path.endswith("/"), f"CRI socket path {path!r} has a trailing '/'")
    for comp in path.split("/")[1:]:
        if comp == "":
            raise GateError(
                f"CRI socket path {path!r} is not canonical (empty component)"
            )
        if comp in (".", ".."):
            raise GateError(
                f"CRI socket path {path!r} is not canonical ({comp!r} component)"
            )


@dataclasses.dataclass(frozen=True)
class CriEndpointSpec:
    socket_path: str
    remote_handler: str = ""

    @property
    def runtime_endpoint_url(self) -> str:
        return f"{UNIX_PREFIX}{self.socket_path}"


@dataclasses.dataclass(frozen=True)
class HandlerSpec:
    handler: str
    endpoint: CriEndpointSpec


def parse_cri_endpoint(spec: str) -> CriEndpointSpec:
    """Parse `cri:<unix-socket>[#<remote-handler>]` (lexical checks only)."""
    expect(
        spec.startswith(HANDLER_PREFIX),
        f"runtime handler {spec!r} is not of the form {HANDLER_PREFIX}<unix-socket-path>",
    )
    rest = spec[len(HANDLER_PREFIX) :]
    if "#" in rest:
        path, remote = rest.split("#", 1)
        expect(
            is_dns_label(remote),
            f"remote runtime handler {remote!r} is not a DNS-1123 label",
        )
    else:
        path, remote = rest, ""
    check_socket_path_lexical(path)
    return CriEndpointSpec(socket_path=path, remote_handler=remote)


def parse_handler_spec(entry: str) -> HandlerSpec:
    """Parse `cri:<socket>[#h]` or `<dns-label>=cri:<socket>[#h]`."""
    if entry.startswith(HANDLER_PREFIX):
        return HandlerSpec(handler=entry, endpoint=parse_cri_endpoint(entry))
    expect(
        "=" in entry,
        f"runtime handler entry {entry!r} is neither {HANDLER_PREFIX}<socket> "
        f"nor <name>={HANDLER_PREFIX}<socket>",
    )
    name, spec = entry.split("=", 1)
    expect(
        is_dns_label(name),
        f"runtime handler name {name!r} is not a DNS-1123 label",
    )
    return HandlerSpec(handler=name, endpoint=parse_cri_endpoint(spec))


def parse_runtime_endpoint_url(url: str) -> str:
    """Parse `unix://<canonical-socket-path>` and return `<canonical-socket-path>`."""
    expect(
        bool(url) and url.startswith(UNIX_PREFIX),
        f"--runtime-endpoint {url!r} must use {UNIX_PREFIX}<canonical-absolute-socket-path>",
    )
    path = url[len(UNIX_PREFIX) :]
    check_socket_path_lexical(path)
    return path


def probe_unix_socket_type(path: str) -> str:
    """Non-blocking probe distinguishing SOCK_STREAM (CRI) vs SOCK_SEQPACKET (native rt.sock)."""
    checks: list[tuple[str, int]] = [("stream", socket.SOCK_STREAM)]
    if hasattr(socket, "SOCK_SEQPACKET"):
        checks.append(("seqpacket", socket.SOCK_SEQPACKET))
    checks.append(("dgram", socket.SOCK_DGRAM))

    for name, sock_type in checks:
        s: socket.socket | None = None
        try:
            s = socket.socket(socket.AF_UNIX, sock_type)
            s.setblocking(False)
            try:
                s.connect(path)
                return name
            except OSError as exc:
                if exc.errno in (errno.EINPROGRESS, errno.EAGAIN, errno.EWOULDBLOCK):
                    return name
                if exc.errno in (errno.EPROTOTYPE, errno.EPROTONOSUPPORT):
                    continue
                if exc.errno in (errno.ECONNREFUSED, errno.EACCES, errno.EPERM):
                    return "unreachable"
                continue
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
    return "unknown"


def verify_unix_socket_fs(
    path: str, *, require_stream: bool = False, label: str = "CRI socket"
) -> str:
    """Verify `path` is canonical, symlink-free, exists, and is a Unix socket."""
    check_socket_path_lexical(path)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise GateError(f"{label} {path!r}: {exc}") from exc
    expect(
        not stat.S_ISLNK(st.st_mode),
        f"{label} {path!r} must not be a symlink",
    )
    canonical = os.path.realpath(path)
    expect(
        canonical == path,
        f"{label} {path!r} is reached through a symlink (resolves to {canonical!r})",
    )
    expect(
        stat.S_ISSOCK(st.st_mode),
        f"{label} {path!r} is not a Unix domain socket",
    )
    sock_kind = probe_unix_socket_type(path)
    if require_stream:
        expect(
            sock_kind != "seqpacket",
            f"{label} {path!r} is a SOCK_SEQPACKET socket (native rustkube-rt transport, not CRI v1)",
        )
    return sock_kind


# ---------------------------------------------------------------------------
# Signal deferral, process-group registry, safe workdir & atomic report I/O
# ---------------------------------------------------------------------------


def _pgid_has_live_procs(pgid: int) -> bool:
    """Return True if any non-zombie process belongs to `pgid`."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True

    proc_root = Path("/proc")
    if proc_root.is_dir():
        found = False
        try:
            for entry in os.scandir(proc_root):
                if not entry.name.isdigit():
                    continue
                try:
                    raw = Path(entry.path, "stat").read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                rparen = raw.rfind(")")
                if rparen < 0:
                    continue
                fields = raw[rparen + 2 :].split()
                if len(fields) < 3:
                    continue
                state = fields[0]
                try:
                    p_pgid = int(fields[2])
                except ValueError:
                    continue
                if p_pgid == pgid and state != "Z":
                    found = True
                    break
            return found
        except OSError:
            pass
    return True


class SignalGuard:
    """Converts SIGINT/SIGTERM into `Interrupted` and supports atomic deferral."""

    def __init__(self) -> None:
        self._deferred = 0
        self._pending_sig: int | None = None
        self._cancelled_sig: int | None = None
        self._installed = False
        self._prev_int: Any = None
        self._prev_term: Any = None

    @property
    def cancelled(self) -> bool:
        return self._cancelled_sig is not None

    @property
    def cancelled_signal(self) -> int | None:
        return self._cancelled_sig

    def install(self) -> None:
        if self._installed:
            return
        self._prev_int = signal.getsignal(signal.SIGINT)
        self._prev_term = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGINT, self._handle)
        signal.signal(signal.SIGTERM, self._handle)
        self._installed = True

    def uninstall(self) -> None:
        if not self._installed:
            return
        signal.signal(signal.SIGINT, self._prev_int)
        signal.signal(signal.SIGTERM, self._prev_term)
        self._installed = False

    def note_signal(self, signum: int) -> None:
        """Record a signal consumed synchronously (`sigtimedwait`) while it was
        blocked at the kernel level; never raises."""
        self._cancelled_sig = signum
        if self._deferred > 0 and self._pending_sig is None:
            self._pending_sig = signum

    def _handle(self, signum: int, _frame: Any) -> None:
        self._cancelled_sig = signum
        if self._deferred > 0:
            if self._pending_sig is None:
                self._pending_sig = signum
            return
        raise Interrupted(f"received signal {signum}")

    def defer(self, *, reraise: bool = True) -> "_SignalDeferCtx":
        """Defer SIGINT/SIGTERM for the block. With `reraise=False` (teardown /
        report publication inside `finally`) a deferred signal is only RECORDED
        (`cancelled_signal`) and never raised out of the block."""
        return _SignalDeferCtx(self, reraise=reraise)

    def _enter_defer(self) -> None:
        self._deferred += 1

    def _exit_defer(self, *, reraise: bool = True) -> None:
        self._deferred = max(0, self._deferred - 1)
        if self._deferred == 0 and self._pending_sig is not None:
            sig = self._pending_sig
            self._pending_sig = None
            if reraise:
                raise Interrupted(f"received deferred signal {sig}")


class _SignalDeferCtx:
    def __init__(self, guard: SignalGuard, *, reraise: bool = True) -> None:
        self._guard = guard
        self._reraise = reraise

    def __enter__(self) -> None:
        self._guard._enter_defer()

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self._guard._exit_defer(reraise=self._reraise)


def exit_code_for_signal(signum: int | None) -> int:
    """Conventional shell exit status for a cancelling signal (`130` / `143`)."""
    if signum is None:
        return 1
    return 128 + int(signum)


@dataclasses.dataclass
class CmdResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_s: float


def _leader_exit_status(pid: int) -> int | None:
    """Observe a child's exit WITHOUT reaping it (`waitid(P_PID, pid, WEXITED |
    WNOWAIT | WNOHANG)`). An unreaped (zombie) leader keeps its PID - and hence
    the numeric PGID - allocated, so group signals can never hit a recycled
    group. Returns a Popen-style returncode (`-signum` if killed), or None
    while the leader is still running. Raises `ChildProcessError` if reaped."""
    res = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
    if res is None:
        return None
    if res.si_code == os.CLD_EXITED:
        return int(res.si_status)
    return -int(res.si_status)


def _leader_is_reaped(pid: int) -> bool:
    """True once `pid` is no longer a waitable child of this process."""
    try:
        _leader_exit_status(pid)
    except ChildProcessError:
        return True
    return False


def _sys_waitpid(pid: int, options: int) -> tuple[int, int]:
    """`waitpid(2)` seam (hermetic tests inject a signal right after the reap)."""
    return os.waitpid(pid, options)


def _reap_leader(proc: subprocess.Popen[Any]) -> None:
    """Reap the (already exited) leader exactly once and record its returncode.
    Callers MUST run this inside `ProcessRegistry._release`'s cancellation-
    deferred, kernel-signal-blocked section (Astra R4 P1-4)."""
    if proc.returncode is not None:
        return
    try:
        _, status = _sys_waitpid(proc.pid, 0)
    except ChildProcessError:
        return
    proc.returncode = os.waitstatus_to_exitcode(status)


def _drain_pipes(
    proc: subprocess.Popen[Any], out_buf: bytearray, err_buf: bytearray, deadline: float
) -> bool:
    """Read stdout/stderr to EOF (or until `deadline`) WITHOUT reaping the child
    (unlike `Popen.communicate`). Returns True once both pipes hit EOF."""
    sel = selectors.DefaultSelector()
    try:
        for fobj, buf in ((proc.stdout, out_buf), (proc.stderr, err_buf)):
            if fobj is not None and not fobj.closed:
                sel.register(fobj.fileno(), selectors.EVENT_READ, buf)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            for key, _ in sel.select(timeout=min(remaining, 0.5)):
                chunk = os.read(key.fd, 65536)
                if chunk:
                    key.data.extend(chunk)
                else:
                    sel.unregister(key.fd)
        return True
    finally:
        sel.close()


def _close_pipes(proc: subprocess.Popen[Any]) -> None:
    for fobj in (proc.stdin, proc.stdout, proc.stderr):
        if fobj is not None:
            try:
                fobj.close()
            except OSError:
                pass


def _exec_identity(st: os.stat_result) -> tuple[int, int, int]:
    """`(st_dev, st_ino, st_size)` of a sealed exec memfd. `st_mtime_ns` is NOT
    part of it: the kernel seals (not timestamps) prove the bytes immutable,
    and even a seal-REJECTED write attempt may bump the mtime."""
    return (st.st_dev, st.st_ino, st.st_size)


# Linux memfd seal ABI (`include/uapi/linux/fcntl.h`; stable since Linux 3.17,
# `F_SEAL_FUTURE_WRITE` since 5.1). CPython only re-exports these from `fcntl`
# on some builds (Python 3.12.16 exports none; 3.12.3 lacks
# `F_SEAL_FUTURE_WRITE`), so every name falls back to the kernel ABI value and
# the kernel itself still verifies the seals via `F_GET_SEALS` (Astra R4 P1-8).
_MEMFD_SEAL_ABI: dict[str, int] = {
    "F_ADD_SEALS": 1033,  # F_LINUX_SPECIFIC_BASE (1024) + 9
    "F_GET_SEALS": 1034,  # F_LINUX_SPECIFIC_BASE (1024) + 10
    "F_SEAL_SEAL": 0x0001,
    "F_SEAL_SHRINK": 0x0002,
    "F_SEAL_GROW": 0x0004,
    "F_SEAL_WRITE": 0x0008,
    "F_SEAL_FUTURE_WRITE": 0x0010,
}


def _resolve_seal_constants(fcntl_mod: Any) -> dict[str, int]:
    """`getattr(fcntl, NAME, <linux ABI value>)` for every memfd seal constant;
    never a bare attribute access, so a Python build that omits some or all of
    them behaves identically."""
    return {name: int(getattr(fcntl_mod, name, abi)) for name, abi in _MEMFD_SEAL_ABI.items()}


_SEALS = _resolve_seal_constants(fcntl)
F_ADD_SEALS = _SEALS["F_ADD_SEALS"]
F_GET_SEALS = _SEALS["F_GET_SEALS"]
F_SEAL_SEAL = _SEALS["F_SEAL_SEAL"]
F_SEAL_SHRINK = _SEALS["F_SEAL_SHRINK"]
F_SEAL_GROW = _SEALS["F_SEAL_GROW"]
F_SEAL_WRITE = _SEALS["F_SEAL_WRITE"]
F_SEAL_FUTURE_WRITE = _SEALS["F_SEAL_FUTURE_WRITE"]

# Kernel seals making a staged executable's bytes immutable (Astra R3 P1-4).
EXEC_SEALS = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE
# `MFD_EXEC` (Linux >= 6.3): request an executable memfd explicitly so the
# `vm.memfd_noexec` policy never silently yields a non-executable inode.
_MFD_EXEC = getattr(os, "MFD_EXEC", 0x0010)


def _apply_exec_seals(fd: int) -> None:
    """Seal a staged memfd against write/shrink/grow and further sealing."""
    fcntl.fcntl(fd, F_ADD_SEALS, EXEC_SEALS)


def _check_exec_seals(fd: int, label: str) -> None:
    """Fail closed unless ALL of `EXEC_SEALS` are set on `fd` (`F_GET_SEALS`)."""
    try:
        seals = fcntl.fcntl(fd, F_GET_SEALS)
    except OSError as exc:
        raise GateError(f"{label}: cannot read memfd seals (F_GET_SEALS): {exc}") from exc
    expect(
        (seals & EXEC_SEALS) == EXEC_SEALS,
        f"{label}: executable is not kernel-sealed (F_GET_SEALS={seals:#x}, "
        f"require {EXEC_SEALS:#x} = SEAL|SHRINK|GROW|WRITE)",
    )


def _memfd_create_exec(name: str) -> int:
    flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    try:
        return os.memfd_create(name, flags | _MFD_EXEC)
    except OSError as exc:
        if exc.errno != errno.EINVAL:
            raise
    # Kernel < 6.3 has no MFD_EXEC (memfds are executable by default there).
    return os.memfd_create(name, flags)


class ExecHandle:
    """Anonymous `memfd_create(MFD_CLOEXEC|MFD_ALLOW_SEALING)` holding the
    SHA-256-verified bytes of a staged binary, kernel-sealed with
    `F_SEAL_WRITE|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL` BEFORE the digest is
    re-verified. No writable on-disk copy exists: spawns execute
    `/proc/self/fd/<fd>` (inherited via `pass_fds`), and `verify()` re-checks
    the seals plus `(st_dev, st_ino, st_size)` before every spawn,
    so the executed bytes are kernel-enforced immutable (Astra R3 P1-4)."""

    def __init__(self, path: str, fd: int, ident: tuple[int, int, int], sha256: str) -> None:
        self.path = path
        self.fd = fd
        self.ident = ident
        self.sha256 = sha256

    def verify(self) -> None:
        expect(self.fd >= 0, f"staged binary {self.path} exec descriptor is closed")
        st = os.fstat(self.fd)
        expect(stat.S_ISREG(st.st_mode), f"staged binary {self.path} exec FD is not a regular file")
        _check_exec_seals(self.fd, f"staged binary {self.path}")
        expect_eq(
            _exec_identity(st),
            self.ident,
            f"staged binary {self.path} (dev, ino, size) changed since SHA-256 verification",
        )

    def exec_path(self) -> str:
        return f"/proc/self/fd/{self.fd}"

    def close(self) -> None:
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1


class ProcessRegistry:
    """Tracks owned child process groups and terminates them deterministically.

    Ownership of a process group is only released once the group is VERIFIED
    gone; a group that survives SIGKILL stays registered (`leaked_pgids`) so the
    caller's teardown keeps reporting it and refuses to delete the workdir.

    PGID-reuse safety: the group leader is never reaped (no `communicate()` /
    `poll()` / `wait()`) while its group is being signalled. Its exit is only
    OBSERVED via `waitid(WNOWAIT)`; the unreaped zombie pins the PID/PGID, and
    the leader is reaped exactly once as the FINAL step after SIGTERM/SIGKILL
    and group-empty confirmation."""

    def __init__(
        self,
        guard: SignalGuard,
        *,
        liveness: Any = None,
        kill_wait_s: float = 2.0,
    ) -> None:
        self._guard = guard
        self._procs: dict[int, subprocess.Popen[Any]] = {}
        self.stopped_pgids: list[int] = []
        self.leaked_pgids: list[int] = []
        self._liveness = liveness if liveness is not None else _pgid_has_live_procs
        self._kill_wait_s = kill_wait_s
        # Optional pre-exec hook (e.g. `PinnedWorkDir.verify_pinned`) run before
        # every spawn so staged binaries only execute from the pinned workdir.
        self.pre_spawn_check: Any = None
        # Group-signal seam (hermetic tests observe leader state at signal time).
        self.killpg: Any = os.killpg
        # Staged path -> verified exec descriptor (P1-7).
        self._exec_handles: dict[str, ExecHandle] = {}

    def register_exec(self, handle: ExecHandle) -> None:
        """Route every spawn of `handle.path` through its verified exec FD."""
        self._exec_handles[handle.path] = handle

    def _exec_target(self, argv: list[str]) -> tuple[str | None, tuple[int, ...]]:
        handle = self._exec_handles.get(argv[0]) if argv else None
        if handle is None:
            return None, ()
        handle.verify()
        return handle.exec_path(), (handle.fd,)

    def owned_pgids(self) -> list[int]:
        return sorted(self._procs)

    def has_owned_live(self) -> bool:
        return any(self._liveness(pgid) for pgid in list(self._procs))

    def spawn(
        self,
        argv: list[str],
        *,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        stdout: Any = subprocess.PIPE,
        stderr: Any = subprocess.PIPE,
        text: bool = True,
    ) -> subprocess.Popen[Any]:
        with self._guard.defer():
            if self.pre_spawn_check is not None:
                self.pre_spawn_check()
            executable, pass_fds = self._exec_target(argv)
            proc = subprocess.Popen(
                argv,
                executable=executable,
                pass_fds=pass_fds,
                env=env,
                cwd=cwd,
                stdout=stdout,
                stderr=stderr,
                text=text,
                start_new_session=True,
                close_fds=True,
            )
            self._procs[proc.pid] = proc
            return proc

    def _signal_group(self, pgid: int, sig: int) -> None:
        try:
            self.killpg(pgid, sig)
        except ProcessLookupError:
            pass
        except PermissionError:
            pass

    def _group_gone(self, pgid: int, proc: subprocess.Popen[Any] | None) -> bool:
        """Group-empty confirmation: no live (non-zombie) member AND the leader
        has exited (observed without reaping)."""
        if self._liveness(pgid):
            return False
        if proc is None or proc.returncode is not None:
            return True
        try:
            return _leader_exit_status(proc.pid) is not None
        except ChildProcessError:
            return True

    def _release(self, pgid: int, proc: subprocess.Popen[Any] | None) -> None:
        """Final step once the group is confirmed empty: reap the leader ONCE.

        The kernel reap (`waitpid`), storing `proc.returncode`, and dropping
        the PGID from the ownership registry form ONE cancellation-atomic
        operation (Astra R4 P1-4): cancellation is deferred AND SIGINT/SIGTERM
        are kernel-blocked across it, so no handler can run between the reap
        (PID/PGID released to the kernel) and the registry update. Otherwise
        an `Interrupted` raised there would leave `returncode is None` with
        the PGID still registered, and teardown would treat a recyclable
        number as owned. A signal that arrived inside is delivered on unblock,
        recorded by the deferring guard, and re-raised only AFTER the
        registry is consistent."""
        with self._guard.defer():
            with _KernelSignalBlock():
                if proc is not None:
                    _reap_leader(proc)
                self._procs.pop(pgid, None)
                if pgid in self.leaked_pgids:
                    self.leaked_pgids.remove(pgid)
                if pgid not in self.stopped_pgids:
                    self.stopped_pgids.append(pgid)

    def _wait_gone(self, pgid: int, proc: subprocess.Popen[Any] | None, wait_s: float) -> bool:
        deadline = time.monotonic() + wait_s
        while True:
            if self._group_gone(pgid, proc):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.02)

    def owns_pgid(self, pgid: int, proc: subprocess.Popen[Any] | None = None) -> bool:
        """Active ownership: `pgid` is still registered AND (when known) its
        leader has not been reaped, i.e. the numeric PGID is still pinned by
        this process. Only an owned PGID may ever be signalled."""
        owned = self._procs.get(pgid)
        if owned is None:
            return False
        if proc is not None and owned is not proc:
            return False
        return owned.returncode is None

    def terminate_pgid(
        self,
        pgid: int,
        proc: subprocess.Popen[Any] | None = None,
        *,
        grace_s: float = 3.0,
        require_graceful: bool = False,
        reap: bool = True,
    ) -> bool:
        """Stop an entire process group (SIGTERM -> wait -> SIGKILL) and verify gone.
        Returns True if the PGID stopped cleanly (or without forced kill when
        `require_graceful=True`). A PGID that is still alive is NOT unregistered
        and its leader stays unreaped (PGID pinned).

        Ownership is checked BEFORE any signal: a PGID that is no longer
        registered (already released / leader reaped) is a no-op returning True,
        so a second call can never signal a recycled group (Astra R3 P1-3).
        With `reap=False` a confirmed-gone group stays registered with its
        leader UNREAPED (PGID pinned) so the caller can drain pipes and reap
        exactly once afterwards via `release_pgid`."""
        if not self.owns_pgid(pgid, proc):
            return True
        if proc is None:
            proc = self._procs.get(pgid)
        escalated = False
        if not self._group_gone(pgid, proc):
            self._signal_group(pgid, signal.SIGTERM)
            if not self._wait_gone(pgid, proc, grace_s):
                escalated = True
                self._signal_group(pgid, signal.SIGKILL)
                self._wait_gone(pgid, proc, self._kill_wait_s)

        if not self._group_gone(pgid, proc):
            # Retain ownership: never drop a live group from the registry.
            if pgid not in self.leaked_pgids:
                self.leaked_pgids.append(pgid)
            return False
        if reap:
            self._release(pgid, proc)
        if require_graceful and escalated:
            return False
        return True

    def release_pgid(self, pgid: int, proc: subprocess.Popen[Any] | None = None) -> bool:
        """Reap + unregister a group already confirmed gone (no signals sent).
        Returns False (ownership retained) if the group is not gone."""
        if not self.owns_pgid(pgid, proc):
            return True
        if proc is None:
            proc = self._procs.get(pgid)
        if not self._group_gone(pgid, proc):
            return False
        self._release(pgid, proc)
        return True

    def terminate_all(self, *, grace_s: float = 3.0) -> list[str]:
        """Stop all registered process groups; returns list of error messages."""
        errors: list[str] = []
        with self._guard.defer():
            for pgid, proc in list(self._procs.items()):
                ok = self.terminate_pgid(pgid, proc, grace_s=grace_s)
                if not ok:
                    errors.append(f"process group {pgid} still has live processes after SIGKILL")
        return errors

    def run(
        self,
        argv: list[str],
        *,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
    ) -> CmdResult:
        """Run a command in its own process group with bounded timeout and PGID cleanup.

        Output is drained and the leader's exit is observed WITHOUT reaping;
        stray group members are signalled while the zombie leader pins the
        PGID, and the leader is reaped last. Raises `GateError` when the
        command's process group cannot be verified gone (ownership is retained
        for the caller's teardown)."""
        t0 = time.monotonic()
        deadline = t0 + timeout_s
        proc = self.spawn(argv, env=env, cwd=cwd, text=False)
        timed_out = False
        out_buf = bytearray()
        err_buf = bytearray()
        teardown_failed = False
        rc = -1
        try:
            status: int | None = None
            if _drain_pipes(proc, out_buf, err_buf, deadline):
                while True:
                    status = _leader_exit_status(proc.pid)
                    if status is not None or time.monotonic() >= deadline:
                        break
                    time.sleep(0.005)
            if status is None:
                timed_out = True
                # Kill WITHOUT reaping: the zombie leader keeps the PGID pinned
                # (and registered) across the pipe drain below; it is reaped
                # exactly once, last, in `finally` (Astra R3 P1-3).
                if not self.terminate_pgid(proc.pid, proc, grace_s=1.0, reap=False):
                    teardown_failed = True
                _drain_pipes(proc, out_buf, err_buf, time.monotonic() + 1.0)
                rc = 124
            else:
                rc = status
        except BaseException:
            # Ownership-checked: a no-op unless the PGID is still pinned by us.
            self.terminate_pgid(proc.pid, proc, grace_s=1.0, reap=False)
            raise
        finally:
            _close_pipes(proc)
            # Ensure no stray background grandchild in the same session survives;
            # the leader is still unreaped here, so the PGID cannot be recycled.
            if self.owns_pgid(proc.pid, proc):
                if self._group_gone(proc.pid, proc):
                    self._release(proc.pid, proc)
                elif not self.terminate_pgid(proc.pid, proc, grace_s=1.0):
                    teardown_failed = True
        if teardown_failed:
            raise GateError(
                f"process group {proc.pid} of {argv[0]!r} still alive after SIGKILL "
                "(ownership retained; teardown failure)"
            )
        return CmdResult(
            argv=list(argv),
            returncode=rc,
            stdout=out_buf.decode("utf-8", errors="replace"),
            stderr=err_buf.decode("utf-8", errors="replace"),
            timed_out=timed_out,
            duration_s=round(time.monotonic() - t0, 4),
        )


def _unescape_mount_bytes(raw: bytes) -> bytes:
    """Decode octal escapes (\\040, \\011, \\012, \\134) from Linux mountinfo."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == 0x5C and i + 3 < n:
            oct_digits = raw[i + 1 : i + 4]
            if all(0x30 <= b <= 0x37 for b in oct_digits):
                out.append(int(oct_digits.decode("ascii"), 8))
                i += 4
                continue
        out.append(raw[i])
        i += 1
    return bytes(out)


def read_mount_points_bytes(mountinfo_path: str = "/proc/self/mountinfo") -> set[bytes]:
    """Parse `/proc/self/mountinfo` as raw bytes; fail closed if unreadable/malformed."""
    try:
        raw = Path(mountinfo_path).read_bytes()
    except OSError as exc:
        raise GateError(f"failed to read {mountinfo_path}: {exc}") from exc
    expect(bool(raw), f"{mountinfo_path} is empty")
    mounts: set[bytes] = set()
    for lineno, line in enumerate(raw.split(b"\n"), start=1):
        if not line:
            continue
        fields = line.split(b" ")
        expect(
            len(fields) >= 7,
            f"malformed {mountinfo_path} line {lineno}: expected >= 7 fields",
        )
        mounts.add(_unescape_mount_bytes(fields[4]))
    return mounts


def path_has_submount(target: Path, mounts: set[bytes]) -> bool:
    """True if `target` or any descendant lies on a mount point."""
    candidates = {
        os.fsencode(str(target)),
        os.fsencode(os.path.abspath(str(target))),
        os.fsencode(os.path.realpath(str(target))),
    }
    for cand in candidates:
        norm = cand.rstrip(b"/") or b"/"
        prefix = norm + b"/"
        for mnt in mounts:
            mnt_norm = mnt.rstrip(b"/") or b"/"
            if mnt_norm == norm or mnt_norm.startswith(prefix):
                return True
    return False


_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _st_id(st: os.stat_result) -> tuple[int, int]:
    return (st.st_dev, st.st_ino)


def verify_trusted_parent_dir(st: os.stat_result, label: str) -> None:
    """A workdir parent is trusted iff it is a real directory owned by root or the
    effective user and is not group/world-writable unless sticky (`/tmp`, `/var/tmp`)."""
    expect(stat.S_ISDIR(st.st_mode), f"{label} is not a directory")
    euid = os.geteuid()
    expect(
        st.st_uid in (0, euid),
        f"{label} is owned by uid {st.st_uid} (expected root or euid {euid})",
    )
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        expect(
            bool(st.st_mode & stat.S_ISVTX),
            f"{label} is group/world-writable without the sticky bit",
        )


def _listdir_at(dir_fd: int) -> list[str]:
    """List a pinned directory through a FRESH `openat(dir_fd, ".")` description:
    a long-lived descriptor's directory stream may be positioned at EOF or carry
    a stale snapshot (e.g. btrfs readdir end-index captured at first read)."""
    lfd = os.open(".", _DIR_OPEN_FLAGS, dir_fd=dir_fd)
    try:
        expect_eq(
            _st_id(os.fstat(lfd)),
            _st_id(os.fstat(dir_fd)),
            "directory listing descriptor identity mismatch",
        )
        return os.listdir(lfd)
    finally:
        os.close(lfd)


def _parse_fdinfo_mnt_id(text: str, context: str) -> int:
    """Extract `mnt_id:` from `/proc/self/fdinfo/<fd>` text (fail closed)."""
    for line in text.splitlines():
        if line.startswith("mnt_id:"):
            raw = line[len("mnt_id:") :].strip()
            expect(raw.isdigit(), f"{context}: malformed fdinfo mnt_id {raw!r}")
            return int(raw)
    raise GateError(f"{context}: fdinfo has no mnt_id (cannot prove mount identity)")


def _fd_mount_id(fd: int) -> int:
    """Mount ID of an open descriptor (`/proc/self/fdinfo/<fd>` `mnt_id:`).
    Unlike `st_dev`, this distinguishes a same-filesystem bind mount. Fails
    closed if fdinfo is unreadable or lacks `mnt_id`."""
    ctx = f"/proc/self/fdinfo/{fd}"
    try:
        with open(ctx, "r", encoding="ascii", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        raise GateError(f"{ctx}: unreadable ({exc}); cannot prove mount identity") from exc
    return _parse_fdinfo_mnt_id(text, ctx)


def _verify_same_mount(child_fd: int, mnt_id: int, label: str) -> None:
    """Refuse to descend into `child_fd` unless it lives on the run dir's mount."""
    child_mnt = _fd_mount_id(child_fd)
    expect(
        child_mnt == mnt_id,
        f"refusing to remove {label}: mount ID {child_mnt} differs from run dir mount ID "
        f"{mnt_id} (bind mount or submount)",
    )


def _rmdir_at(name: str, dir_fd: int) -> None:
    """`unlinkat(dir_fd, name, AT_REMOVEDIR)` seam."""
    os.rmdir(name, dir_fd=dir_fd)


def _verify_dir_unlinked(fd: int, label: str) -> None:
    """A successful `rmdir` only proves SOME directory named `name` was
    removed; the pinned directory is proven removed iff its own open FD now
    reports `st_nlink == 0`."""
    nlink = os.fstat(fd).st_nlink
    expect(
        nlink == 0,
        f"{label}: pinned directory still linked after rmdir (st_nlink={nlink}); "
        "a different directory was removed",
    )


def _rmtree_at(dir_fd: int, dir_dev: int, label: str, mnt_id: int | None = None) -> None:
    """FD-anchored recursive deletion: every entry is removed with `unlinkat`
    relative to the pinned `dir_fd`; subdirectories are opened `O_NOFOLLOW`,
    identity-checked against their parent entry, mount-ID-checked (`mnt_id`,
    catches same-filesystem bind mounts that appeared after any mountinfo
    snapshot), recursed, re-verified, `rmdir`-ed while the child FD is still
    open, and proven gone via `fstat(child_fd).st_nlink == 0`. Never follows
    symlinks, never crosses a mount (`st_dev` AND `mnt_id`)."""
    if mnt_id is None:
        mnt_id = _fd_mount_id(dir_fd)
    for name in _listdir_at(dir_fd):
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode):
            os.unlink(name, dir_fd=dir_fd)
            continue
        expect(
            st.st_dev == dir_dev,
            f"refusing to remove {label}/{name}: mount point (st_dev differs)",
        )
        child_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
        try:
            expect_eq(
                _st_id(os.fstat(child_fd)),
                _st_id(st),
                f"{label}/{name}: directory entry swapped during removal",
            )
            _verify_same_mount(child_fd, mnt_id, f"{label}/{name}")
            _rmtree_at(child_fd, dir_dev, f"{label}/{name}", mnt_id)
            st_again = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            expect_eq(
                _st_id(st_again),
                _st_id(st),
                f"{label}/{name}: directory entry swapped before rmdir",
            )
            _rmdir_at(name, dir_fd)
            _verify_dir_unlinked(child_fd, f"{label}/{name}")
        finally:
            os.close(child_fd)


class PinnedWorkDir:
    """Private `0700` work directory pinned by an OPEN `O_DIRECTORY|O_NOFOLLOW`
    descriptor (created via `mkdirat` under a verified trusted parent descriptor).

    Both descriptors stay open from creation, through staged binary execution
    (`verify_pinned` runs before every spawn), until FD-anchored removal."""

    def __init__(self, base_dir: str | None = None, prefix: str = "rkc-") -> None:
        raw_base = base_dir or os.environ.get("TMPDIR") or "/var/tmp"
        real_base = os.path.realpath(raw_base)
        self.base_path = Path(real_base)
        self.base_fd = os.open(real_base, _DIR_OPEN_FLAGS)
        self.fd = -1
        self._sub_fds: dict[str, int] = {}
        self._held: list[ExecHandle] = []
        self._removed = False
        try:
            base_st = os.fstat(self.base_fd)
            verify_trusted_parent_dir(base_st, f"work base {real_base!r}")
            expect_eq(
                _st_id(os.lstat(real_base)),
                _st_id(base_st),
                f"work base {real_base!r} identity changed while opening",
            )
            self.base_id = _st_id(base_st)

            name: str | None = None
            for _ in range(32):
                candidate = f"{prefix}{secrets.token_hex(4)}"
                try:
                    os.mkdir(candidate, 0o700, dir_fd=self.base_fd)
                    name = candidate
                    break
                except FileExistsError:
                    continue
            if name is None:
                raise GateError(f"failed to create unique workdir under {real_base!r}")
            self.name = name
            self.path = self.base_path / name
            self.fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=self.base_fd)
            st = os.fstat(self.fd)
            expect_eq(st.st_uid, os.geteuid(), f"workdir {self.path} owner")
            expect_eq(stat.S_IMODE(st.st_mode), 0o700, f"workdir {self.path} mode")
            self.dir_id = _st_id(st)
            # Mount identity of the run dir (fail closed if unprovable).
            self.mnt_id = _fd_mount_id(self.fd)
        except BaseException:
            self._close_fds()
            raise

    def hold(self, handle: ExecHandle) -> None:
        """Keep a staged binary's exec FD open for the workdir's lifetime."""
        self._held.append(handle)

    def _close_fds(self) -> None:
        for handle in self._held:
            handle.close()
        self._held.clear()
        for sub_fd in self._sub_fds.values():
            try:
                os.close(sub_fd)
            except OSError:
                pass
        self._sub_fds.clear()
        for attr in ("fd", "base_fd"):
            fd = getattr(self, attr, -1)
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, attr, -1)

    def release(self) -> None:
        """Close the pinned descriptors WITHOUT deleting (workdir preserved)."""
        self._close_fds()

    def make_subdir(self, name: str) -> Path:
        """Create a private `0700` subdirectory via `mkdirat` on the pinned FD and
        keep it pinned by an open descriptor for later identity verification."""
        expect("/" not in name and name not in ("", ".", ".."), f"invalid subdir name {name!r}")
        os.mkdir(name, 0o700, dir_fd=self.fd)
        self._sub_fds[name] = os.open(name, _DIR_OPEN_FLAGS, dir_fd=self.fd)
        return self.path / name

    def subdir_fd(self, name: str) -> int:
        expect(name in self._sub_fds, f"subdir {name!r} is not pinned")
        return self._sub_fds[name]

    def verify_pinned(self) -> None:
        """Verify base, workdir, and pinned subdirs still resolve (by path AND by
        parent-FD entry) to the identities captured at creation."""
        expect(self.fd >= 0 and self.base_fd >= 0, f"workdir {self.path} descriptor is closed")
        expect_eq(
            _st_id(os.fstat(self.base_fd)),
            self.base_id,
            f"work base {self.base_path} pinned descriptor identity changed",
        )
        expect_eq(
            _st_id(os.lstat(self.base_path)),
            self.base_id,
            f"work base {self.base_path} identity changed",
        )
        entry_st = os.stat(self.name, dir_fd=self.base_fd, follow_symlinks=False)
        expect(
            not stat.S_ISLNK(entry_st.st_mode),
            f"workdir {self.path} replaced by symlink",
        )
        expect_eq(
            _st_id(entry_st),
            self.dir_id,
            f"workdir {self.path} (st_dev, st_ino) changed since creation",
        )
        st = os.lstat(self.path)
        expect(not stat.S_ISLNK(st.st_mode), f"workdir {self.path} replaced by symlink")
        expect_eq(
            _st_id(st),
            self.dir_id,
            f"workdir {self.path} (st_dev, st_ino) changed since creation",
        )
        for sub, sub_fd in self._sub_fds.items():
            sub_entry = os.stat(sub, dir_fd=self.fd, follow_symlinks=False)
            expect_eq(
                _st_id(sub_entry),
                _st_id(os.fstat(sub_fd)),
                f"workdir subdir {self.path / sub} identity changed",
            )

    def cleanup(self, *, mountinfo_path: str = "/proc/self/mountinfo") -> None:
        if self._removed:
            return
        self.verify_pinned()
        if Path(mountinfo_path).exists():
            mounts = read_mount_points_bytes(mountinfo_path)
            expect(
                not path_has_submount(self.path, mounts),
                f"refusing to remove workdir {self.path}: active mount point beneath path",
            )
        expect_eq(
            _fd_mount_id(self.fd),
            self.mnt_id,
            f"workdir {self.path} mount ID changed since creation",
        )
        _rmtree_at(self.fd, self.dir_id[0], str(self.path), self.mnt_id)
        # Verify the parent entry still names the pinned directory before rmdir.
        entry_st = os.stat(self.name, dir_fd=self.base_fd, follow_symlinks=False)
        expect_eq(
            _st_id(entry_st),
            self.dir_id,
            f"workdir {self.path} entry swapped before final rmdir",
        )
        # Keep the pinned FD open across rmdir and prove THIS directory is gone.
        _rmdir_at(self.name, self.base_fd)
        _verify_dir_unlinked(self.fd, f"workdir {self.path}")
        self._removed = True
        self._close_fds()


@dataclasses.dataclass(frozen=True)
class StagedBinary:
    source_path: str
    staged_path: str
    sha256: str
    sha256_verified: bool
    pin_source: str
    # Sealed memfd of the verified bytes; spawns exec `/proc/self/fd/<fd>`.
    exec_handle: Any = dataclasses.field(default=None, compare=False)


def stage_verified_binary(
    src_path: str,
    dst_dir: Path,
    dst_name: str,
    *,
    expected_sha256: str | None,
    pinned_table: dict[str, str],
    allow_unpinned: bool,
    dst_dir_fd: int | None = None,
) -> StagedBinary:
    """Stage a binary into an anonymous, kernel-SEALED memfd (Astra R3 P1-4).

    1. `memfd_create(MFD_CLOEXEC|MFD_ALLOW_SEALING)` and copy the source bytes
       while computing SHA-256 in the same pass;
    2. check the digest against `--crictl-sha256` / the pinned table;
    3. `F_ADD_SEALS(F_SEAL_WRITE|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL)` and
       confirm them via `F_GET_SEALS`;
    4. re-hash the SEALED memfd (`pread`) and require the identical digest.

    The verified bytes are therefore immutable at the kernel level: no path,
    `/proc/self/fd` reopen, `ftruncate`, or `mmap` can alter them. NOTHING is
    written to `dst_dir`; `staged_path` (`dst_dir/dst_name`) is only the logical
    argv[0] key routed by `ProcessRegistry.register_exec` to
    `/proc/self/fd/<memfd>`, so an unregistered spawn fails closed
    (`ENOENT`). `dst_dir_fd` is accepted for API compatibility only. The caller
    owns (and must close) the returned `exec_handle`."""
    del dst_dir_fd  # no on-disk staging copy exists any more
    expect(bool(src_path), "binary path is empty")
    if expected_sha256 is not None:
        norm_expected = expected_sha256.strip().lower()
        expect(
            bool(HEX64_RE.match(norm_expected)),
            f"invalid --crictl-sha256 {expected_sha256!r}: must be 64 lowercase/uppercase hex chars",
        )
    else:
        norm_expected = None

    expect(
        "/" not in dst_name and dst_name not in ("", ".", ".."),
        f"invalid staged binary name {dst_name!r}",
    )
    real_src = os.path.realpath(src_path)
    dst_path = dst_dir / dst_name
    hasher = hashlib.sha256()
    total = 0
    mfd: int | None = None
    src_fd = os.open(real_src, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        st = os.fstat(src_fd)
        expect(
            stat.S_ISREG(st.st_mode),
            f"binary {src_path!r} (resolved {real_src!r}) is not a regular file",
        )
        expect(
            bool(st.st_mode & 0o111),
            f"binary {src_path!r} is not executable",
        )
        mfd = _memfd_create_exec(dst_name)
        while True:
            chunk = os.read(src_fd, 65536)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
            view = memoryview(chunk)
            written = 0
            while written < len(chunk):
                written += os.write(mfd, view[written:])
    except BaseException:
        if mfd is not None:
            os.close(mfd)
        raise
    finally:
        os.close(src_fd)

    try:
        digest = hasher.hexdigest()
        verified = False
        pin_source = "unpinned"
        if norm_expected is not None:
            if digest != norm_expected:
                raise GateError(
                    f"SHA-256 mismatch for {src_path!r}: expected {norm_expected}, got {digest}"
                )
            verified = True
            pin_source = "cli-sha256"
        elif digest in pinned_table:
            verified = True
            pin_source = f"manifest:{pinned_table[digest]}"
        elif not allow_unpinned:
            raise GateError(
                f"unpinned crictl binary {src_path!r} (sha256={digest}): provide --crictl-sha256 "
                "or a pinned release binary (or --allow-system-crictl with --non-strict)"
            )

        # Seal FIRST, then re-verify the digest on the now-immutable bytes.
        _apply_exec_seals(mfd)
        _check_exec_seals(mfd, f"staged binary {dst_path}")
        est = os.fstat(mfd)
        expect(stat.S_ISREG(est.st_mode), f"staged binary {dst_path} is not a regular file")
        expect(
            bool(est.st_mode & 0o100),
            f"staged binary {dst_path}: memfd is not executable (vm.memfd_noexec policy?)",
        )
        expect_eq(est.st_size, total, f"staged binary {dst_path} sealed size")
        rehash = hashlib.sha256()
        offset = 0
        while True:
            chunk = os.pread(mfd, 65536, offset)
            if not chunk:
                break
            rehash.update(chunk)
            offset += len(chunk)
        expect_eq(rehash.hexdigest(), digest, f"staged binary {dst_path} sealed-memfd SHA-256")
        handle = ExecHandle(str(dst_path), mfd, _exec_identity(est), digest)
    except BaseException:
        os.close(mfd)
        raise

    return StagedBinary(
        source_path=real_src,
        staged_path=str(dst_path),
        sha256=digest,
        sha256_verified=verified,
        pin_source=pin_source,
        exec_handle=handle,
    )


class ReportIO:
    """Syscall seam for report publication (hermetic fault injection)."""

    def write(self, fd: int, data: memoryview) -> int:
        return os.write(fd, data)

    def fsync(self, fd: int) -> None:
        os.fsync(fd)

    def replace(self, src: str, dst: str, dir_fd: int) -> None:
        os.replace(src, dst, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)

    def fsync_dir(self, dir_fd: int) -> None:
        os.fsync(dir_fd)

    def unlink(self, name: str, dir_fd: int) -> None:
        os.unlink(name, dir_fd=dir_fd)


def _open_report_parent(report_path: Path) -> tuple[int, str]:
    """Open the report's parent directory (`O_DIRECTORY|O_NOFOLLOW`) and verify
    the destination entry, if present, is a regular non-symlink file."""
    parent = report_path.parent
    name = report_path.name
    expect(name not in ("", ".", ".."), f"invalid --report-json path: {report_path}")
    expect(parent.is_dir(), f"report parent directory does not exist: {parent}")
    pfd = os.open(parent, _DIR_OPEN_FLAGS)
    try:
        _check_report_dest(pfd, name, report_path)
    except BaseException:
        os.close(pfd)
        raise
    return pfd, name


def _check_report_dest(pfd: int, name: str, report_path: Path) -> None:
    try:
        st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
    except FileNotFoundError:
        return
    expect(
        not stat.S_ISLNK(st.st_mode),
        f"refusing to write --report-json to symlink: {report_path}",
    )
    expect(
        stat.S_ISREG(st.st_mode),
        f"refusing to write --report-json to non-regular file: {report_path}",
    )


def _stage_report_tmp(
    pfd: int, name: str, payload: dict[str, Any], io: ReportIO
) -> tuple[str, tuple[int, int]]:
    """Write + `fsync` the payload into a fresh `0600` temp entry
    (`O_CREAT|O_EXCL|O_NOFOLLOW`) beside the destination; returns its name and
    `(st_dev, st_ino)` (from `fstat` of the write FD). On failure the temp
    entry is unlinked and the error propagates."""
    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    tmp_name: str | None = None
    tmp_fd: int | None = None
    for _ in range(32):
        candidate = f".{name}.tmp.{secrets.token_hex(6)}"
        try:
            tmp_fd = os.open(candidate, flags, 0o600, dir_fd=pfd)
            tmp_name = candidate
            break
        except FileExistsError:
            continue
    if tmp_fd is None or tmp_name is None:
        raise GateError(f"failed to stage temp report for {name}")
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += io.write(tmp_fd, view[written:])
        io.fsync(tmp_fd)
        tmp_id = _st_id(os.fstat(tmp_fd))
    except BaseException:
        os.close(tmp_fd)
        _unlink_quiet(io, tmp_name, pfd)
        raise
    os.close(tmp_fd)
    return tmp_name, tmp_id


def _unlink_quiet(io: ReportIO, name: str, pfd: int) -> bool:
    try:
        io.unlink(name, pfd)
        return True
    except FileNotFoundError:
        return True
    except OSError:
        return False


REPORT_LOCK_TIMEOUT_S = 30.0


class _ReportDestLock:
    """Exclusive `flock(LOCK_EX)` on a destination-scoped lockfile
    `.<name>.lock`, opened through the PINNED parent directory FD
    (`O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, `0600`, must be a regular file).

    Every co-operating publisher of the same report destination holds it
    continuously across staging -> `renameat` -> directory `fsync` -> and, on
    failure, the identity check + recovery `replace`/`unlink` + directory
    `fsync` (Astra R4 P1-5), so no other publisher can swap the destination
    entry between `_identity_ok()` and the recovery mutation. The lockfile is
    never unlinked (unlinking a lockfile reopens the very race it closes).
    Acquisition polls `LOCK_NB` (signals stay deliverable) and fails closed
    after `timeout_s`."""

    def __init__(self, pfd: int, name: str, timeout_s: float = REPORT_LOCK_TIMEOUT_S) -> None:
        self._pfd = pfd
        self._lock_name = f".{name}.lock"
        self._timeout_s = timeout_s
        self._fd: int | None = None

    def __enter__(self) -> "_ReportDestLock":
        flags = (
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(self._lock_name, flags, 0o600, dir_fd=self._pfd)
        try:
            expect(
                stat.S_ISREG(os.fstat(fd).st_mode),
                f"report lock {self._lock_name} is not a regular file",
            )
            deadline = time.monotonic() + self._timeout_s
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise GateError(
                            f"report lock {self._lock_name} still held by another publisher "
                            f"after {self._timeout_s}s"
                        ) from None
                    time.sleep(0.005)
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        return self

    def __exit__(self, _t: Any, _e: Any, _tb: Any) -> None:
        fd, self._fd = self._fd, None
        if fd is not None:
            os.close(fd)  # closing the only OFD releases the flock


def _report_dest_lock(pfd: int, name: str) -> Any:
    """Destination-scoped publication lock (seam for the R4 P1-5 mutant)."""
    return _ReportDestLock(pfd, name)


def write_report_atomic(
    report_path: Path, payload: dict[str, Any], *, io: ReportIO | None = None
) -> None:
    """Atomically write a JSON report: `0600` temp (`O_CREAT|O_EXCL|O_NOFOLLOW`)
    + `fsync`, `renameat` over the destination, then `fsync` the directory.
    Refuses symlink or directory targets."""
    rio = io if io is not None else ReportIO()
    pfd, name = _open_report_parent(report_path)
    try:
        with _report_dest_lock(pfd, name):
            tmp, _tmp_id = _stage_report_tmp(pfd, name, payload, rio)
            try:
                _check_report_dest(pfd, name, report_path)
                rio.replace(tmp, name, pfd)
            except BaseException:
                _unlink_quiet(rio, tmp, pfd)
                raise
            rio.fsync_dir(pfd)
    finally:
        os.close(pfd)


def _mark_publish_failure(
    rc: int, report: dict[str, Any], exc: BaseException, removed: bool
) -> tuple[int, dict[str, Any]]:
    report["report_write_error"] = str(exc) or type(exc).__name__
    report["report_on_disk"] = "removed" if removed else "unknown"
    report["counts_for_gate"] = False
    if rc == 0:
        rc = 1
        report["verdict"] = "FAIL"
        report["exit_code"] = rc
    return rc, report


GUARDED_SIGNALS = frozenset({signal.SIGINT, signal.SIGTERM})


def _drain_blocked_signals() -> list[int]:
    """Synchronously consume every pending (kernel-blocked) SIGINT/SIGTERM."""
    got: list[int] = []
    while True:
        info = signal.sigtimedwait(GUARDED_SIGNALS, 0)
        if info is None:
            return got
        got.append(int(info.si_signo))


def _guarded_signals_pending() -> bool:
    return bool(signal.sigpending() & GUARDED_SIGNALS)


class _KernelSignalBlock:
    """`pthread_sigmask(SIG_BLOCK, {SIGINT, SIGTERM})` for a short, NON-blocking
    section that spawns no child processes (a child would inherit the mask).
    The harness is single-threaded, so the per-thread mask is process-wide.
    While blocked no Python-level handler can run, so a check-then-act
    sequence inside is atomic with respect to cancellation. On exit the prior
    mask is restored; a signal that raced in after the final drain is then
    delivered to the installed handler (recorded by a deferring `SignalGuard`;
    an `Interrupted` it raises is swallowed because the guard already recorded
    the signal and the caller decides the outcome)."""

    def __init__(self) -> None:
        self._old: Any = None

    def __enter__(self) -> "_KernelSignalBlock":
        self._old = signal.pthread_sigmask(signal.SIG_BLOCK, GUARDED_SIGNALS)
        return self

    def __exit__(self, _t: Any, _e: Any, _tb: Any) -> None:
        if self._old is None:
            return
        old, self._old = self._old, None
        try:
            signal.pthread_sigmask(signal.SIG_SETMASK, old)
        except Interrupted:
            pass


def _dest_matches(pfd: int, name: str, ident: tuple[int, int]) -> bool | None:
    """True iff `name` (relative to the PINNED parent FD) is still the inode
    `ident`; None if absent. Raises `OSError` if it cannot be inspected."""
    try:
        st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    return stat.S_ISREG(st.st_mode) and _st_id(st) == ident


def _retract_committed_report(
    io: ReportIO,
    pfd: int,
    name: str,
    committed_id: tuple[int, int],
    fail_report: dict[str, Any],
) -> dict[str, Any]:
    """Compensating retraction after a COMMITTED report could not be made
    durable (directory `fsync` failed). Uses the SAME pinned parent FD as the
    commit and only touches the destination while it is still the committed
    inode `(st_dev, st_ino)`:

      1. atomically replace it with the demoted `FAIL` report (`renameat`);
      2. otherwise unlink it (`unlinkat`).

    The caller holds the destination lock (`_report_dest_lock`) throughout,
    so the identity check and the mutation are not separated by another
    co-operating publisher's swap (Astra R4 P1-5).

    `retracted: True` (with `durable: True`) is recorded ONLY after the
    recovery directory `fsync` succeeded. If that `fsync` fails, the record
    keeps `retracted: False`, `durable: False`, `uncertain_durability: True`
    and the error: the earlier PASS may reappear after a crash, so the caller
    surfaces the event on stdout AND stderr (Astra R4 P1-6).

    Returns the structured `publication_recovery` record; `retracted: False`
    means a report this run committed may still be visible on disk."""
    errors: list[str] = []
    rec: dict[str, Any] = {
        "attempted": True,
        "retracted": False,
        "method": None,
        "durable": False,
        "uncertain_durability": False,
        "on_disk": "committed-report-may-persist",
        "committed_inode": list(committed_id),
        "error": None,
    }

    def _identity_ok(step: str) -> bool | None:
        try:
            ok = _dest_matches(pfd, name, committed_id)
        except OSError as exc:
            errors.append(f"{step}: cannot inspect destination: {exc}")
            return False
        if ok is False:
            errors.append(
                f"{step}: destination is no longer the committed report inode "
                f"{committed_id} (left untouched)"
            )
        return ok

    def _finish(method: str, on_disk: str) -> dict[str, Any]:
        """Record the retraction only once the directory `fsync` made it durable."""
        rec["method"] = method
        try:
            io.fsync_dir(pfd)
        except OSError as exc:
            errors.append(f"directory fsync after retraction ({method}) failed: {exc}")
            rec.update(
                retracted=False,
                durable=False,
                uncertain_durability=True,
                on_disk=f"{on_disk}-not-durable (committed report may reappear after a crash)",
            )
        else:
            rec.update(retracted=True, durable=True, on_disk=on_disk)
        rec["error"] = "; ".join(errors) or None
        return rec

    ok = _identity_ok("pre-retraction check")
    if ok is None:
        return _finish("already-absent", "absent")
    if ok:
        payload = dict(fail_report)
        payload["publication_recovery"] = {
            "attempted": True,
            "retracted": True,
            "method": "replaced-with-fail",
        }
        tmp: str | None = None
        try:
            tmp, _ = _stage_report_tmp(pfd, name, payload, io)
            again = _identity_ok("replace-with-FAIL")
            if again:
                io.replace(tmp, name, pfd)
                tmp = None
                return _finish("replaced-with-fail", "FAIL")
            if again is None:
                return _finish("already-absent", "absent")
        except OSError as exc:
            errors.append(f"replace-with-FAIL failed: {exc}")
        finally:
            if tmp is not None:
                _unlink_quiet(io, tmp, pfd)
        if _identity_ok("unlink") is True:
            try:
                io.unlink(name, pfd)
            except FileNotFoundError:
                return _finish("already-absent", "absent")
            except OSError as exc:
                errors.append(f"unlink failed: {exc}")
            else:
                return _finish("unlinked", "absent")
    rec["error"] = "; ".join(errors) or "retraction not possible"
    return rec


def _recovery_needs_escalation(rec: dict[str, Any]) -> bool:
    """Escalate (stdout + stderr) unless the retraction is BOTH done and
    durable: an un-`fsync`ed retraction may be undone by a crash (R4 P1-6)."""
    return rec.get("retracted") is not True or rec.get("durable") is not True


def _emit_publication_recovery(report: dict[str, Any]) -> None:
    """Surface an UNRETRACTED (or not durably retracted) publication failure
    as ONE structured JSON line on BOTH stdout and stderr (consumers that
    never re-read the report file still see it next to the non-zero exit
    status)."""
    line = json.dumps(
        {
            "gate": GATE_ID,
            "event": "publication_recovery",
            "verdict": report.get("verdict"),
            "exit_code": report.get("exit_code"),
            "counts_for_gate": False,
            "publication_recovery": report.get("publication_recovery"),
        },
        sort_keys=True,
    )
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.write(line + "\n")
            stream.flush()
        except (OSError, ValueError):
            pass


def publish_final_report(
    report_path: Path | None,
    build: Any,
    guard: SignalGuard,
    *,
    io: ReportIO | None = None,
    max_attempts: int = 4,
) -> tuple[int, dict[str, Any]]:
    """Publish the final verdict through ONE commit point shared by the file
    and the exit status. The caller keeps SIGINT/SIGTERM deferred throughout:

      1. `build(sig)` finalizes the verdict for the current signal snapshot;
      2. the payload is written to a temp entry and `fsync`-ed;
      3. SIGINT/SIGTERM are BLOCKED at the kernel level (`pthread_sigmask`)
         for the final non-blocking commit section (no child is spawned in it);
      4. destination re-check, then PRE-COMMIT recheck of both the guard and
         the kernel pending set: if a signal arrived, it is consumed and
         recorded, the temp is unlinked, signals are unblocked and an
         `INTERRUPTED` report is rebuilt (nothing published);
      5. COMMIT: `renameat` over the destination via the PINNED parent FD, the
         destination is verified to be the committed temp inode, then the
         directory is `fsync`-ed; any signal pending by then is ABSORBED
         (consumed before unblocking), so the exit code always matches the
         committed report (Astra R3 P1-1);
      6. if the directory `fsync` fails, the committed report is retracted
         through the same pinned FD (atomic replace with `FAIL`, else unlink,
         both only while the destination is still the committed inode). If
         retraction fails OR its directory `fsync` fails (uncertain
         durability), the returned report carries
         `publication_recovery.retracted == false`, it is emitted as a JSON
         line on stdout AND stderr, and the exit code is non-zero
         (Astra R3 P1-2, R4 P1-6).

    Steps 2-6 run under an exclusive destination-scoped `flock`
    (`_report_dest_lock`) shared by every co-operating publisher, so recovery
    never mutates another publisher's report (Astra R4 P1-5).

    Consumer contract: a run counts for the gate ONLY if the process exit
    status is `0` AND the report on disk has `verdict == "PASS"`,
    `exit_code == 0`, and `counts_for_gate == true`. A report file whose
    `counts_for_gate` is true but whose producing process exited non-zero
    (e.g. an unretractable publication failure) MUST NOT count.

    A staging failure (e.g. `ENOSPC`) never leaves a PASS behind: the
    destination (possibly a stale/INCOMPLETE report) is unlinked best-effort
    and a PASS verdict is demoted to FAIL (`rc=1`)."""
    rio = io if io is not None else ReportIO()
    rc = 1
    report: dict[str, Any] = {}
    for _attempt in range(max_attempts):
        sig = guard.cancelled_signal
        rc, report = build(sig)
        if report_path is None:
            if guard.cancelled_signal == sig:
                return rc, report
            continue
        pfd: int | None = None
        name = report_path.name
        tmp: str | None = None
        tmp_id: tuple[int, int] = (-1, -1)
        committed = False
        lock: Any = None
        try:
            pfd, name = _open_report_parent(report_path)
            # Held through commit, dir fsync and any recovery (R4 P1-5); it is
            # released in `finally`, i.e. after the `except` recovery below.
            pending_lock = _report_dest_lock(pfd, name)
            pending_lock.__enter__()
            lock = pending_lock
            tmp, tmp_id = _stage_report_tmp(pfd, name, report, rio)
            post_commit_exc: BaseException | None = None
            with _KernelSignalBlock():
                _check_report_dest(pfd, name, report_path)
                raced = _drain_blocked_signals()
                for got in raced:
                    guard.note_signal(got)
                if raced or guard.cancelled_signal != sig:
                    # Pre-commit signal: discard the temp, rebuild INTERRUPTED.
                    _unlink_quiet(rio, tmp, pfd)
                    tmp = None
                    continue
                rio.replace(tmp, name, pfd)  # ---- COMMIT POINT ----
                tmp = None
                committed = True
                try:
                    expect(
                        _dest_matches(pfd, name, tmp_id) is True,
                        f"report {report_path}: destination is not the committed temp inode",
                    )
                    rio.fsync_dir(pfd)
                except BaseException as exc:
                    post_commit_exc = exc
                # Absorb any signal that arrived after the commit decision.
                _drain_blocked_signals()
            if post_commit_exc is None:
                return rc, report  # post-commit signals are absorbed
            rc, report = _mark_publish_failure(rc, report, post_commit_exc, False)
            rec = _retract_committed_report(rio, pfd, name, tmp_id, report)
            report["publication_recovery"] = rec
            report["report_on_disk"] = rec["on_disk"]
            if _recovery_needs_escalation(rec):
                _emit_publication_recovery(report)
            return rc, report
        except BaseException as exc:
            if committed and pfd is not None:
                # Unexpected failure AFTER the commit: never unlink by name
                # blindly; retract only the committed inode via the pinned FD.
                rc, report = _mark_publish_failure(rc, report, exc, False)
                rec = _retract_committed_report(rio, pfd, name, tmp_id, report)
                report["publication_recovery"] = rec
                report["report_on_disk"] = rec["on_disk"]
                if _recovery_needs_escalation(rec):
                    _emit_publication_recovery(report)
                return rc, report
            removed = False
            if pfd is not None and lock is not None:
                # Only a lock holder may touch the shared destination entry.
                if tmp is not None:
                    _unlink_quiet(rio, tmp, pfd)
                removed = _unlink_quiet(rio, name, pfd)
            if guard.cancelled_signal != sig:
                continue
            return _mark_publish_failure(rc, report, exc, removed)
        finally:
            if lock is not None:
                lock.__exit__(None, None, None)
            if pfd is not None:
                os.close(pfd)
    # Signal storm: every attempt was pre-empted before commit. Nothing was
    # published by this call; never report success.
    report["report_write_error"] = "report publication pre-empted by repeated signals"
    report["counts_for_gate"] = False
    if rc == 0:
        rc = 1
        report["verdict"] = "FAIL"
        report["exit_code"] = rc
    return rc, report


# ---------------------------------------------------------------------------
# Strict Fail-Closed Parsers & Validators for `crictl` and `rustkube ctl`
# ---------------------------------------------------------------------------


def _json_pairs_no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """`object_pairs_hook` rejecting ANY duplicate key at any nesting depth
    (default `json` silently keeps only the LAST duplicate)."""
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise GateError(f"duplicate JSON key {key!r} (ambiguous document rejected)")
        out[key] = val
    return out


def _strict_json_decoder() -> json.JSONDecoder:
    # Late-bound global lookup so a harness mutant can swap the hook.
    return json.JSONDecoder(object_pairs_hook=_json_pairs_no_dups)


def parse_strict_json_object(raw: str, context: str) -> dict[str, Any]:
    """Decode exactly ONE JSON object, rejecting empty, truncated, or trailing
    garbage, and duplicate keys at any depth."""
    stripped = raw.strip()
    expect(bool(stripped), f"{context}: empty JSON output")
    decoder = _strict_json_decoder()
    try:
        obj, end_idx = decoder.raw_decode(stripped)
    except json.JSONDecodeError as exc:
        raise GateError(f"{context}: invalid/truncated JSON: {exc}") from exc
    except GateError as exc:
        raise GateError(f"{context}: {exc}") from exc
    trailing = stripped[end_idx:].strip()
    expect(
        not trailing,
        f"{context}: unexpected trailing data after JSON object: {trailing[:80]!r}",
    )
    expect(
        isinstance(obj, dict),
        f"{context}: expected top-level JSON object, got {type(obj).__name__}",
    )
    return obj


def parse_crictl_version(raw: str) -> dict[str, str]:
    """Parse upstream `crictl version` text output strictly and require CRI v1."""
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    expect(bool(lines), "crictl version returned empty output")
    parsed: dict[str, str] = {}
    for ln in lines:
        expect(
            ":" in ln,
            f"crictl version: malformed line (missing ':'): {ln!r}",
        )
        key, val = ln.split(":", 1)
        key = key.strip()
        val = val.strip()
        expect(bool(key) and bool(val), f"crictl version: empty key/value in {ln!r}")
        parsed[key] = val
    for req_key in ("Version", "RuntimeName", "RuntimeVersion", "RuntimeApiVersion"):
        expect(
            req_key in parsed and bool(parsed[req_key]),
            f"crictl version: missing required field {req_key!r} (got keys={sorted(parsed)})",
        )
    api_ver = parsed["RuntimeApiVersion"]
    expect(
        bool(CRI_V1_API_RE.match(api_ver)),
        f"crictl version: RuntimeApiVersion {api_ver!r} is not CRI v1 (v1alpha2 rejected)",
    )
    return parsed


@dataclasses.dataclass(frozen=True)
class ExpectedPod:
    name: str
    namespace: str
    uid: str
    container_name: str
    expected_state: str = "CONTAINER_RUNNING"
    kubelet_container_id: str | None = None
    expected_runtime_handler: str | None = None


def _parse_int_timestamp(value: Any, context: str) -> int:
    if isinstance(value, bool):
        raise GateError(f"{context}: createdAt must not be bool")
    if isinstance(value, int):
        ts = value
    elif isinstance(value, str) and value.strip().isdigit():
        ts = int(value.strip())
    else:
        raise GateError(f"{context}: invalid createdAt {value!r}")
    expect(ts > 0, f"{context}: createdAt must be positive (got {ts})")
    return ts


RFC3339_FULL_RE = re.compile(
    rf"^\d{{4}}-\d{{2}}-\d{{2}}T\d{{2}}:\d{{2}}:\d{{2}}(?:\.\d{{1,9}})?(?:Z|{RFC3339_OFFSET_PATTERN})$"
)


def _parse_created_at(value: Any, context: str) -> int:
    """`crictl inspect` `status.createdAt`: upstream cri-tools v1.34.0 renders it
    as RFC3339Nano (`time.Unix(0, ns).Format(time.RFC3339Nano)`, e.g.
    `2026-12-06T12:00:00.123456789Z`); a positive integer/epoch-ns form is also
    accepted. Empty, bogus, calendar-invalid, and non-positive values are
    rejected. Returns epoch nanoseconds."""
    if isinstance(value, str) and RFC3339_FULL_RE.match(value):
        try:
            ns = _parse_rfc3339_ns(value)
        except (ValueError, OverflowError) as exc:
            raise GateError(f"{context}: invalid createdAt {value!r}: {exc}") from exc
        expect(ns > 0, f"{context}: createdAt must be after the epoch (got {value!r})")
        return ns
    return _parse_int_timestamp(value, context)


def validate_crictl_pods_json(
    raw: str,
    target: ExpectedPod,
    *,
    baseline_sandbox_ids: set[str],
) -> dict[str, Any]:
    """Validate `crictl pods -o json` and return the uniquely attributed RustKube sandbox."""
    doc = parse_strict_json_object(raw, "crictl pods -o json")
    expect("items" in doc, "crictl pods -o json: missing top-level 'items' key")
    items = doc["items"]
    expect(
        isinstance(items, list),
        f"crictl pods -o json: 'items' must be a list, got {type(items).__name__}",
    )

    matches: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        expect(
            isinstance(item, dict),
            f"crictl pods -o json: items[{idx}] must be an object",
        )
        sb_id = item.get("id")
        expect(
            isinstance(sb_id, str) and bool(sb_id.strip()),
            f"crictl pods -o json: items[{idx}] missing non-empty string 'id'",
        )
        meta = item.get("metadata")
        labels = item.get("labels")
        if not isinstance(meta, dict):
            meta = {}
        if not isinstance(labels, dict):
            labels = {}

        meta_uid = meta.get("uid")
        label_uid = labels.get(LABEL_POD_UID)
        meta_name = meta.get("name")
        meta_ns = meta.get("namespace")

        is_candidate = (
            meta_uid == target.uid
            or label_uid == target.uid
            or (meta_name == target.name and meta_ns == target.namespace)
            or (
                labels.get(LABEL_POD_NAME) == target.name
                and labels.get(LABEL_POD_NAMESPACE) == target.namespace
            )
        )
        if not is_candidate:
            continue

        # Strict metadata-vs-label cross-check on every matching candidate.
        expect_eq(
            meta_uid,
            target.uid,
            f"sandbox {sb_id}: metadata.uid mismatch",
        )
        expect_eq(
            label_uid,
            target.uid,
            f"sandbox {sb_id}: label {LABEL_POD_UID!r} mismatch",
        )
        expect_eq(
            meta_name,
            target.name,
            f"sandbox {sb_id}: metadata.name mismatch",
        )
        expect_eq(
            labels.get(LABEL_POD_NAME),
            target.name,
            f"sandbox {sb_id}: label {LABEL_POD_NAME!r} mismatch",
        )
        expect_eq(
            meta_ns,
            target.namespace,
            f"sandbox {sb_id}: metadata.namespace mismatch",
        )
        expect_eq(
            labels.get(LABEL_POD_NAMESPACE),
            target.namespace,
            f"sandbox {sb_id}: label {LABEL_POD_NAMESPACE!r} mismatch",
        )
        expect_eq(
            labels.get(LABEL_MANAGED),
            "true",
            f"sandbox {sb_id}: missing/wrong RustKube ownership label {LABEL_MANAGED!r}",
        )
        expect_eq(
            item.get("state"),
            "SANDBOX_READY",
            f"sandbox {sb_id}: expected state 'SANDBOX_READY'",
        )
        _parse_int_timestamp(item.get("createdAt"), f"sandbox {sb_id}")
        expect(
            sb_id not in baseline_sandbox_ids,
            f"sandbox {sb_id}: stale pre-existing sandbox found in baseline",
        )
        if target.expected_runtime_handler is not None:
            expect_eq(
                item.get("runtimeHandler", ""),
                target.expected_runtime_handler,
                f"sandbox {sb_id}: runtimeHandler mismatch",
            )
        matches.append(item)

    expect(
        len(matches) == 1,
        f"crictl pods -o json: expected exactly 1 Ready RustKube sandbox for "
        f"{target.namespace}/{target.name} (uid={target.uid}), found {len(matches)}",
    )
    return matches[0]


def validate_crictl_ps_json(
    raw: str,
    target: ExpectedPod,
    sandbox_id: str,
    *,
    baseline_container_ids: set[str],
    pod_scoped: bool = False,
) -> dict[str, Any]:
    """Validate `crictl ps -a -o json` and return the uniquely attributed RustKube container."""
    doc = parse_strict_json_object(raw, "crictl ps -a -o json")
    expect(
        "containers" in doc,
        "crictl ps -a -o json: missing top-level 'containers' key",
    )
    containers = doc["containers"]
    expect(
        isinstance(containers, list),
        f"crictl ps -a -o json: 'containers' must be a list, got {type(containers).__name__}",
    )

    matches: list[dict[str, Any]] = []
    for idx, c in enumerate(containers):
        expect(
            isinstance(c, dict),
            f"crictl ps -a -o json: containers[{idx}] must be an object",
        )
        cid = c.get("id")
        expect(
            isinstance(cid, str) and bool(cid.strip()),
            f"crictl ps -a -o json: containers[{idx}] missing non-empty string 'id'",
        )
        c_sb_id = c.get("podSandboxId")
        if pod_scoped:
            expect_eq(
                c_sb_id,
                sandbox_id,
                f"crictl ps --pod {sandbox_id}: leaked foreign container {cid} with podSandboxId={c_sb_id!r}",
            )

        meta = c.get("metadata")
        labels = c.get("labels")
        if not isinstance(meta, dict):
            meta = {}
        if not isinstance(labels, dict):
            labels = {}

        cname = meta.get("name")
        label_uid = labels.get(LABEL_POD_UID)
        is_candidate = (
            c_sb_id == sandbox_id and cname == target.container_name
        ) or (
            label_uid == target.uid and cname == target.container_name
        )
        if not is_candidate:
            continue

        expect_eq(
            c_sb_id,
            sandbox_id,
            f"container {cid}: podSandboxId attribution mismatch",
        )
        expect_eq(
            cname,
            target.container_name,
            f"container {cid}: metadata.name mismatch",
        )
        expect_eq(
            labels.get(LABEL_MANAGED),
            "true",
            f"container {cid}: missing/wrong {LABEL_MANAGED!r} label",
        )
        expect_eq(
            labels.get(LABEL_POD_UID),
            target.uid,
            f"container {cid}: label {LABEL_POD_UID!r} mismatch",
        )
        expect_eq(
            labels.get(LABEL_POD_NAME),
            target.name,
            f"container {cid}: label {LABEL_POD_NAME!r} mismatch",
        )
        expect_eq(
            labels.get(LABEL_POD_NAMESPACE),
            target.namespace,
            f"container {cid}: label {LABEL_POD_NAMESPACE!r} mismatch",
        )
        expect_eq(
            labels.get(LABEL_CONTAINER_NAME),
            target.container_name,
            f"container {cid}: label {LABEL_CONTAINER_NAME!r} mismatch",
        )
        rk_cid = labels.get(LABEL_CONTAINER_ID)
        expect(
            isinstance(rk_cid, str) and bool(rk_cid.strip()),
            f"container {cid}: missing non-empty {LABEL_CONTAINER_ID!r} label",
        )
        if target.kubelet_container_id is not None:
            expect_eq(
                rk_cid,
                target.kubelet_container_id,
                f"container {cid}: {LABEL_CONTAINER_ID!r} mismatch",
            )
        expect_eq(
            c.get("state"),
            target.expected_state,
            f"container {cid}: unexpected state",
        )
        _parse_int_timestamp(c.get("createdAt"), f"container {cid}")
        expect(
            cid not in baseline_container_ids,
            f"container {cid}: stale pre-existing container found in baseline",
        )
        matches.append(c)

    expect(
        len(matches) == 1,
        f"crictl ps -a -o json: expected exactly 1 container {target.container_name!r} "
        f"in sandbox {sandbox_id!r}, found {len(matches)}",
    )
    return matches[0]


def _check_rfc3339_offset(tz_part: str, ts: str) -> None:
    """Reject a numeric zone offset outside `[+-](00..23):(00..59)` BEFORE
    `datetime.fromisoformat` (which normalizes `+00:60` to `+01:00`)."""
    if not RFC3339_OFFSET_RE.match(tz_part):
        raise ValueError(f"invalid RFC3339 zone offset {tz_part!r} in {ts!r}")


def _parse_rfc3339_ns(ts: str) -> int:
    """Parse RFC3339/RFC3339Nano timestamp into monotonic integer nanoseconds."""
    if ts.endswith("Z"):
        body = ts[:-1]
        tz_part = "+00:00"
    else:
        tz_part = ts[-6:]
        body = ts[:-6]
    _check_rfc3339_offset(tz_part, ts)
    if "." in body:
        sec_part, frac_part = body.split(".", 1)
    else:
        sec_part, frac_part = body, ""
    nanos = int(frac_part.ljust(9, "0")[:9]) if frac_part else 0
    dt = datetime.datetime.fromisoformat(f"{sec_part}{tz_part}")
    epoch_s = int(dt.timestamp())
    return epoch_s * 1_000_000_000 + nanos


def _split_expected_streams(
    expected_lines: list[str],
) -> tuple[list[str], list[str], list[tuple[str, str]]]:
    """Partition ordered expected log lines into `(stdout_lines, stderr_lines, tagged_entries)`.
    Lines containing `'stderr'` (or prefixed `'stderr:'`) belong to stderr; all others to stdout."""
    out_lines: list[str] = []
    err_lines: list[str] = []
    tagged: list[tuple[str, str]] = []
    for raw in expected_lines:
        if raw.startswith("stderr:"):
            msg = raw[len("stderr:") :]
            err_lines.append(msg)
            tagged.append(("stderr", msg))
        elif raw.startswith("stdout:"):
            msg = raw[len("stdout:") :]
            out_lines.append(msg)
            tagged.append(("stdout", msg))
        elif "stderr" in raw:
            err_lines.append(raw)
            tagged.append(("stderr", raw))
        else:
            out_lines.append(raw)
            tagged.append(("stdout", raw))
    return out_lines, err_lines, tagged


def _check_ts_stream(lines: list[str], expected: list[str], label: str) -> None:
    expect_eq(len(lines), len(expected), f"{label}: line count mismatch")
    prev_ns = -1
    stripped: list[str] = []
    for idx, line in enumerate(lines):
        m = RFC3339_NANO_LINE_RE.match(line)
        expect(
            m is not None,
            f"{label}: line {idx} missing RFC3339 timestamp prefix: {line!r}",
        )
        if m is None:
            raise GateError("unreachable")
        try:
            cur_ns = _parse_rfc3339_ns(m.group(1))
        except (ValueError, OverflowError) as exc:
            raise GateError(f"{label}: line {idx} invalid RFC3339 timestamp: {exc}") from exc
        expect(
            cur_ns >= prev_ns,
            f"{label}: non-monotonic timestamp at line {idx} ({m.group(1)})",
        )
        prev_ns = cur_ns
        stripped.append(m.group(2))
    expect_eq(stripped, expected, f"{label}: timestamp-stripped payload mismatch")


def validate_logs_output(
    *,
    full_stdout: str,
    full_stderr: str,
    tail_stdout: str,
    tail_stderr: str,
    ts_stdout: str,
    ts_stderr: str,
    tail_ts_stdout: str,
    tail_ts_stderr: str,
    expected_lines: list[str],
    tail_n: int,
    label: str = "crictl logs",
) -> dict[str, Any]:
    """Strictly verify full logs, `--tail N`, `-t`/`--timestamps`, and `--tail N -t`
    across BOTH stdout and stderr streams (matching upstream `cri-tools` `ReadLogs`)."""
    expect(len(expected_lines) >= tail_n >= 1, f"{label}: invalid tail_n={tail_n}")
    exp_out, exp_err, tagged = _split_expected_streams(expected_lines)
    tail_tagged = tagged[-tail_n:]
    exp_tail_out = [m for s, m in tail_tagged if s == "stdout"]
    exp_tail_err = [m for s, m in tail_tagged if s == "stderr"]

    full_out_lines = full_stdout.splitlines()
    full_err_lines = full_stderr.splitlines()
    for err_msg in exp_err:
        expect(
            err_msg not in full_out_lines,
            f"{label}: stderr log line {err_msg!r} bled into stdout",
        )
    for out_msg in exp_out:
        expect(
            out_msg not in full_err_lines,
            f"{label}: stdout log line {out_msg!r} bled into stderr",
        )
    expect_eq(full_out_lines, exp_out, f"{label}: full log payload mismatch (stdout)")
    expect_eq(full_err_lines, exp_err, f"{label}: full log payload mismatch (stderr)")

    tail_out_lines = tail_stdout.splitlines()
    tail_err_lines = tail_stderr.splitlines()
    expect_eq(
        len(tail_out_lines) + len(tail_err_lines),
        tail_n,
        f"{label} --tail {tail_n}: tail log mismatch (total lines)",
    )
    expect_eq(tail_out_lines, exp_tail_out, f"{label} --tail {tail_n}: tail log mismatch (stdout)")
    expect_eq(tail_err_lines, exp_tail_err, f"{label} --tail {tail_n}: tail log mismatch (stderr)")

    _check_ts_stream(ts_stdout.splitlines(), exp_out, f"{label} -t (stdout)")
    _check_ts_stream(ts_stderr.splitlines(), exp_err, f"{label} -t (stderr)")
    _check_ts_stream(
        tail_ts_stdout.splitlines(), exp_tail_out, f"{label} --tail {tail_n} -t (stdout)"
    )
    _check_ts_stream(
        tail_ts_stderr.splitlines(), exp_tail_err, f"{label} --tail {tail_n} -t (stderr)"
    )
    return {
        "stdout_lines": len(full_out_lines),
        "stderr_lines": len(full_err_lines),
        "tail_count": len(tail_out_lines) + len(tail_err_lines),
        "timestamps_verified": True,
    }


def _exec_exit_status_re(code: int) -> re.Pattern[str]:
    """Matches the remote exit status in an upstream `crictl exec` diagnostic, e.g.
    `level=fatal msg="execing command in container: command terminated with exit code 42"`
    (non-TTY logrus) or `FATA[0000] ... command terminated with exit code 42` (TTY)."""
    return re.compile(rf"\bexit (?:code|status)[ :=]*{int(code)}\b")


def validate_exec_results(
    *,
    ok_res: CmdResult,
    fail_res: CmdResult,
    bogus_res: CmdResult,
    out_marker: str,
    err_marker: str,
    fail_out_marker: str,
    fail_err_marker: str,
    expected_fail_code: int = DEFAULT_EXEC_FAIL_CODE,
    label: str = "crictl exec",
    allow_upstream_wrapped_exit: bool = False,
) -> dict[str, Any]:
    """Strictly verify exit-code propagation (0 and non-zero) and stdout/stderr separation.

    Non-zero exit contract:
      * `exact` (always accepted; REQUIRED for native `rustkube ctl exec`): the
        remote status is propagated verbatim (`rc == expected_fail_code`) and
        stderr carries exactly the remote stderr payload.
      * `upstream-wrapped` (only with `allow_upstream_wrapped_exit=True`, i.e. real
        upstream `cri-tools v1.34.0` `crictl exec`, which returns the remote
        `command terminated with exit code N` as a CLI error and `logrus.Fatal`s):
        a clean non-zero exit (`0 < rc < 124`), stdout exactly the remote stdout
        payload, the remote stderr payload line present on stderr, AND a
        diagnostic line naming the exact remote exit status.
    Exit 0, missing stdout/stderr payloads, stream bleed, and a bare collapsed
    exit code without a remote-status diagnostic are always rejected."""
    expect_eq(
        ok_res.returncode,
        0,
        f"{label} (exit 0): unexpected exit code; stderr={ok_res.stderr!r}",
    )
    ok_stdout_lines = ok_res.stdout.splitlines()
    ok_stderr_lines = ok_res.stderr.splitlines()
    expect(
        err_marker not in ok_res.stdout,
        f"{label} (exit 0): stderr bled into stdout: {ok_res.stdout!r}",
    )
    expect(
        out_marker not in ok_res.stderr,
        f"{label} (exit 0): stdout bled into stderr: {ok_res.stderr!r}",
    )
    expect_eq(
        ok_stdout_lines,
        [out_marker],
        f"{label} (exit 0): stdout payload mismatch",
    )
    expect_eq(
        ok_stderr_lines,
        [err_marker],
        f"{label} (exit 0): stderr payload mismatch",
    )

    fail_ctx = f"{label} (remote exit {expected_fail_code})"
    expect(
        fail_res.returncode != 0,
        f"{fail_ctx}: non-zero exit code not propagated accurately "
        f"(got rc=0; wrapper masking rejected; stderr={fail_res.stderr!r})",
    )
    expect(
        fail_err_marker not in fail_res.stdout,
        f"{fail_ctx}: stderr bled into stdout: {fail_res.stdout!r}",
    )
    expect(
        fail_out_marker not in fail_res.stderr,
        f"{fail_ctx}: stdout bled into stderr: {fail_res.stderr!r}",
    )
    expect_eq(
        fail_res.stdout.splitlines(),
        [fail_out_marker],
        f"{fail_ctx}: stdout payload mismatch",
    )
    fail_stderr_lines = fail_res.stderr.splitlines()
    expect(
        fail_err_marker in fail_stderr_lines,
        f"{fail_ctx}: remote stderr payload {fail_err_marker!r} missing from stderr "
        f"(got {fail_res.stderr!r})",
    )

    if fail_res.returncode == expected_fail_code and fail_stderr_lines == [fail_err_marker]:
        nonzero_mode = "exact"
    else:
        status_re = _exec_exit_status_re(expected_fail_code)
        diagnostics = [ln for ln in fail_stderr_lines if ln != fail_err_marker]
        has_status_diag = any(status_re.search(ln) for ln in diagnostics)
        expect(
            allow_upstream_wrapped_exit and has_status_diag,
            f"{fail_ctx}: non-zero exit code not propagated accurately "
            f"(got rc={fail_res.returncode}, stderr={fail_res.stderr!r}; exit-code collapse "
            "without a remote exit-status diagnostic rejected)",
        )
        expect_clean_failure(
            fail_res.returncode,
            f"{fail_ctx} (upstream-wrapped)",
            fail_res.stdout,
            fail_res.stderr,
        )
        nonzero_mode = "upstream-wrapped"

    expect_clean_failure(
        bogus_res.returncode,
        f"{label} (nonexistent container)",
        bogus_res.stdout,
        bogus_res.stderr,
    )
    return {
        "zero_exit_ok": True,
        "nonzero_exit_code": fail_res.returncode,
        "nonzero_exit_mode": nonzero_mode,
        "remote_exit_status": expected_fail_code,
        "stdout_stderr_separated": True,
        "bogus_container_rejected": True,
    }


def parse_strict_json_single_object(raw: str, context: str) -> dict[str, Any]:
    """Like `parse_strict_json_object`, but also accepts a JSON array holding exactly
    ONE object (newer `crictl inspect` releases may emit a list per requested ID)."""
    stripped = raw.strip()
    expect(bool(stripped), f"{context}: empty JSON output")
    if not stripped.startswith("["):
        return parse_strict_json_object(raw, context)
    decoder = _strict_json_decoder()
    try:
        obj, end_idx = decoder.raw_decode(stripped)
    except json.JSONDecodeError as exc:
        raise GateError(f"{context}: invalid/truncated JSON: {exc}") from exc
    except GateError as exc:
        raise GateError(f"{context}: {exc}") from exc
    trailing = stripped[end_idx:].strip()
    expect(not trailing, f"{context}: unexpected trailing data after JSON value: {trailing[:80]!r}")
    expect(
        isinstance(obj, list) and len(obj) == 1 and isinstance(obj[0], dict),
        f"{context}: expected exactly one JSON object, got {obj!r:.120}",
    )
    return obj[0]


def _uint_field(value: Any, context: str) -> int:
    """Decode a protojson (u)int64 that may be serialized as a decimal string."""
    if isinstance(value, bool):
        raise GateError(f"{context}: must not be bool")
    if isinstance(value, int):
        out = value
    elif isinstance(value, str) and value.strip().isdigit():
        out = int(value.strip())
    else:
        raise GateError(f"{context}: invalid unsigned integer {value!r}")
    expect(out >= 0, f"{context}: must be >= 0 (got {out})")
    return out


def _normalize_image_ref(ref: str) -> set[str]:
    """Equivalent spellings of an image reference (`busybox:1.36` ->
    `docker.io/library/busybox:1.36`) for repoTags matching."""
    out = {ref}
    first = ref.split("/", 1)[0]
    has_registry = "/" in ref and ("." in first or ":" in first or first == "localhost")
    if not has_registry:
        if "/" in ref:
            out.add(f"docker.io/{ref}")
        else:
            out.add(f"docker.io/library/{ref}")
    return out


def validate_crictl_images_json(raw: str, container: dict[str, Any]) -> dict[str, Any]:
    """Validate `crictl images -o json`: non-empty well-formed image list that
    contains the image backing the verified target container."""
    doc = parse_strict_json_object(raw, "crictl images -o json")
    expect("images" in doc, "crictl images -o json: missing top-level 'images' key")
    images = doc["images"]
    expect(
        isinstance(images, list) and len(images) > 0,
        f"crictl images -o json: 'images' must be a non-empty list (got {images!r:.120})",
    )
    for idx, img in enumerate(images):
        expect(isinstance(img, dict), f"crictl images -o json: images[{idx}] must be an object")
        expect(
            isinstance(img.get("id"), str) and bool(img["id"].strip()),
            f"crictl images -o json: images[{idx}] missing non-empty string 'id'",
        )
        for key in ("repoTags", "repoDigests"):
            val = img.get(key)
            expect(
                val is None or (isinstance(val, list) and all(isinstance(v, str) for v in val)),
                f"crictl images -o json: images[{idx}].{key} must be a list of strings",
            )
        if "size" in img:
            _uint_field(img["size"], f"crictl images -o json: images[{idx}].size")

    image_ref = container.get("imageRef")
    spec = container.get("image")
    image_name = spec.get("image") if isinstance(spec, dict) else None
    wanted_ids = {v for v in (image_ref,) if isinstance(v, str) and v}
    wanted_tags: set[str] = set()
    if isinstance(image_name, str) and image_name:
        wanted_ids.add(image_name)
        wanted_tags |= _normalize_image_ref(image_name)
    expect(
        bool(wanted_ids),
        "crictl images: target container exposes neither 'imageRef' nor 'image.image'",
    )
    hits = []
    for img in images:
        tags = set(img.get("repoTags") or [])
        digests = set(img.get("repoDigests") or [])
        if img["id"] in wanted_ids or (digests & wanted_ids) or (tags & wanted_tags):
            hits.append(img)
    expect(
        len(hits) >= 1,
        f"crictl images -o json: image of target container (imageRef={image_ref!r}, "
        f"image={image_name!r}) not listed",
    )
    return {"image_count": len(images), "target_image_id": hits[0]["id"]}


def validate_crictl_inspect_json(
    raw: str, target: ExpectedPod, container_id: str, sandbox_id: str
) -> dict[str, Any]:
    """Validate `crictl inspect -o json <id>` status for the attributed container."""
    doc = parse_strict_json_single_object(raw, "crictl inspect -o json")
    status = doc.get("status")
    expect(isinstance(status, dict), "crictl inspect -o json: missing 'status' object")
    if not isinstance(status, dict):
        raise GateError("unreachable")
    expect_eq(status.get("id"), container_id, "crictl inspect: status.id mismatch")
    meta = status.get("metadata")
    expect(isinstance(meta, dict), "crictl inspect: missing status.metadata object")
    if isinstance(meta, dict):
        expect_eq(meta.get("name"), target.container_name, "crictl inspect: status.metadata.name mismatch")
    expect_eq(status.get("state"), target.expected_state, "crictl inspect: unexpected status.state")
    labels = status.get("labels")
    expect(isinstance(labels, dict), "crictl inspect: missing status.labels object")
    if isinstance(labels, dict):
        expect_eq(labels.get(LABEL_POD_UID), target.uid, f"crictl inspect: label {LABEL_POD_UID!r} mismatch")
        expect_eq(labels.get(LABEL_MANAGED), "true", f"crictl inspect: label {LABEL_MANAGED!r} mismatch")
    _parse_created_at(status.get("createdAt"), "crictl inspect status")
    info = doc.get("info")
    if isinstance(info, dict) and "sandboxID" in info:
        expect_eq(info.get("sandboxID"), sandbox_id, "crictl inspect: info.sandboxID mismatch")
    return {"container_id": container_id, "state": status.get("state")}


def validate_crictl_stats_json(raw: str, target: ExpectedPod, container_id: str) -> dict[str, Any]:
    """Validate `crictl stats -o json --id <id>`: exactly one stats entry for the
    attributed container with live CPU and memory samples."""
    doc = parse_strict_json_object(raw, "crictl stats -o json")
    expect("stats" in doc, "crictl stats -o json: missing top-level 'stats' key")
    entries = doc["stats"]
    expect(
        isinstance(entries, list) and len(entries) > 0,
        f"crictl stats -o json: 'stats' must be a non-empty list (got {entries!r:.120})",
    )
    hits = []
    for idx, ent in enumerate(entries):
        expect(isinstance(ent, dict), f"crictl stats -o json: stats[{idx}] must be an object")
        attrs = ent.get("attributes")
        expect(isinstance(attrs, dict), f"crictl stats -o json: stats[{idx}] missing 'attributes'")
        if not isinstance(attrs, dict):
            raise GateError("unreachable")
        # `--id <cid>` is a scoped probe: any other container in the response
        # means the runtime ignored the filter (foreign data must not pass).
        expect(
            attrs.get("id") == container_id,
            f"crictl stats --id {container_id}: response leaked foreign container "
            f"{attrs.get('id')!r} (stats[{idx}])",
        )
        hits.append(ent)
    expect(
        len(hits) == 1,
        f"crictl stats -o json: expected exactly 1 stats entry for container {container_id}, found {len(hits)}",
    )
    ent = hits[0]
    attrs = ent["attributes"]
    meta = attrs.get("metadata")
    expect(
        isinstance(meta, dict) and meta.get("name") == target.container_name,
        f"crictl stats: attributes.metadata.name mismatch (got {meta!r})",
    )
    cpu = ent.get("cpu")
    expect(isinstance(cpu, dict), "crictl stats: missing 'cpu' sample")
    mem = ent.get("memory")
    expect(isinstance(mem, dict), "crictl stats: missing 'memory' sample")
    if not isinstance(cpu, dict) or not isinstance(mem, dict):
        raise GateError("unreachable")
    expect(_uint_field(cpu.get("timestamp"), "crictl stats cpu.timestamp") > 0, "crictl stats: cpu.timestamp must be > 0")
    usage = cpu.get("usageCoreNanoSeconds")
    expect(isinstance(usage, dict), "crictl stats: missing cpu.usageCoreNanoSeconds")
    cpu_ns = _uint_field((usage or {}).get("value", 0), "crictl stats cpu.usageCoreNanoSeconds.value")
    expect(_uint_field(mem.get("timestamp"), "crictl stats memory.timestamp") > 0, "crictl stats: memory.timestamp must be > 0")
    ws = mem.get("workingSetBytes")
    expect(isinstance(ws, dict), "crictl stats: missing memory.workingSetBytes")
    ws_bytes = _uint_field((ws or {}).get("value", 0), "crictl stats memory.workingSetBytes.value")
    return {"container_id": container_id, "cpu_usage_core_ns": cpu_ns, "memory_working_set_bytes": ws_bytes}


CRICTL_CONFIG_NAME = "crictl.yaml"


def render_crictl_config(runtime_endpoint: str, timeout_s: float) -> str:
    """Harness-owned `crictl` config (cri-tools v1.34.0 `crictl.yaml` keys).
    Without `--config`, crictl falls back to the HOST `/etc/crictl.yaml` (or
    warns on stderr when it is missing), which would make exact stdout/stderr
    checks depend on host state."""
    parse_runtime_endpoint_url(runtime_endpoint)
    ep = json.dumps(runtime_endpoint)  # JSON string == valid YAML double-quoted scalar
    return (
        f"runtime-endpoint: {ep}\n"
        f"image-endpoint: {ep}\n"
        f"timeout: {max(1, int(timeout_s))}\n"
        "debug: false\n"
        "pull-image-on-create: false\n"
        "disable-pull-on-run: false\n"
    )


def write_crictl_config(workdir: "PinnedWorkDir", runtime_endpoint: str, timeout_s: float) -> str:
    """Materialize `crictl.yaml` inside the pinned private workdir via
    `openat(workdir.fd, O_CREAT|O_EXCL|O_NOFOLLOW, 0600)`; returns its path."""
    data = render_crictl_config(runtime_endpoint, timeout_s).encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(CRICTL_CONFIG_NAME, flags, 0o600, dir_fd=workdir.fd)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    finally:
        os.close(fd)
    workdir.verify_pinned()
    return str(workdir.path / CRICTL_CONFIG_NAME)


def _crictl_argv(crictl_bin: str, config_path: str, endpoint: str, *args: str) -> list[str]:
    """EVERY `crictl` invocation carries `--config <harness-owned crictl.yaml>`."""
    expect(bool(config_path), "crictl invocation without the harness-owned --config")
    return [crictl_bin, "--config", config_path, "--runtime-endpoint", endpoint, *args]


def validate_native_no_cri_facade(
    crictl_bin: str,
    native_socket_path: str,
    registry: ProcessRegistry,
    *,
    config_path: str,
    env: dict[str, str] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    """Explicit negative check: `crictl` against the native `rustkube-rt` socket
    MUST fail cleanly, proving the native runtime exposes NO CRI server facade."""
    sock_kind = verify_unix_socket_fs(
        native_socket_path, require_stream=False, label="native runtime socket"
    )
    endpoint_url = f"{UNIX_PREFIX}{native_socket_path}"

    ver_res = registry.run(
        _crictl_argv(crictl_bin, config_path, endpoint_url, "version"),
        env=env,
        timeout_s=timeout_s,
    )
    expect_clean_failure(
        ver_res.returncode,
        f"native runtime negative check (`crictl version` on {endpoint_url})",
        ver_res.stdout,
        ver_res.stderr,
    )
    # Double-check stdout does not accidentally contain valid CRI version output.
    if ver_res.stdout.strip():
        try:
            parse_crictl_version(ver_res.stdout)
        except GateError:
            pass
        else:
            raise GateError(
                f"native runtime {native_socket_path!r} unexpectedly emitted valid CRI version output"
            )

    pods_res = registry.run(
        _crictl_argv(crictl_bin, config_path, endpoint_url, "pods", "-o", "json"),
        env=env,
        timeout_s=timeout_s,
    )
    expect_clean_failure(
        pods_res.returncode,
        f"native runtime negative check (`crictl pods -o json` on {endpoint_url})",
        pods_res.stdout,
        pods_res.stderr,
    )
    if pods_res.stdout.strip():
        try:
            doc = parse_strict_json_object(pods_res.stdout, "native negative probe")
        except GateError:
            doc = None
        if doc is not None and isinstance(doc.get("items"), list):
            raise GateError(
                f"native runtime {native_socket_path!r} unexpectedly emitted CRI pods JSON"
            )

    return {
        "native_socket": native_socket_path,
        "socket_type": sock_kind,
        "crictl_version_rc": ver_res.returncode,
        "crictl_pods_rc": pods_res.returncode,
        "cri_facade_absent": True,
    }


def _ctl_prefix(ctl_bin: str) -> list[str]:
    """Return `[ctl_bin]` for `rustkube-ctl` symlink or `[ctl_bin, 'ctl']` for `rustkube`."""
    if Path(ctl_bin).name == "rustkube-ctl":
        return [ctl_bin]
    return [ctl_bin, "ctl"]


def validate_doc_comments_for_native_ctl(doc_paths: list[Path]) -> dict[str, Any]:
    """Verify Rust CLI `//!` / `///` doc-comments document native `rustkube ctl`
    inspection commands (`pods`, `ps`, `logs`, `exec`) and the no-CRI-facade design."""
    expect(bool(doc_paths), "doc_paths list must not be empty")
    doc_lines: list[str] = []
    scanned: list[str] = []
    for p in doc_paths:
        expect(p.is_file(), f"CLI doc source not found: {p}")
        text = p.read_text(encoding="utf-8")
        scanned.append(str(p))
        for raw_line in text.splitlines():
            stripped = raw_line.lstrip()
            if stripped.startswith("//!") or stripped.startswith("///"):
                doc_lines.append(stripped)

    combined = "\n".join(doc_lines)
    expect(
        bool(combined.strip()),
        f"no Rust doc-comments (`//!` / `///`) found in {scanned}",
    )
    for sub in NATIVE_CTL_SUBCOMMANDS:
        pat = re.compile(rf"\brustkube(?:\s+ctl|-ctl)\s+{re.escape(sub)}\b")
        expect(
            bool(pat.search(combined)),
            f"CLI doc-comments in {scanned} do not document native command `rustkube ctl {sub}`",
        )
    expect(
        "rt.sock" in combined or "--runtime-socket" in combined,
        f"CLI doc-comments in {scanned} do not document native runtime socket (`rt.sock` / `--runtime-socket`)",
    )
    expect(
        "no cri" in combined.lower() or "native runtime" in combined.lower(),
        f"CLI doc-comments in {scanned} do not explain native-runtime inspection (no CRI facade)",
    )
    return {"scanned_files": scanned, "documented_subcommands": list(NATIVE_CTL_SUBCOMMANDS)}


def validate_rustkube_ctl_native(
    ctl_bin: str,
    registry: ProcessRegistry,
    *,
    native_socket_path: str | None,
    native_target: ExpectedPod | None,
    expected_log_lines: list[str],
    tail_n: int,
    doc_source_paths: list[Path] | None = None,
    env: dict[str, str] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    """Verify `rustkube ctl` native-runtime inspection commands, `--help` documentation,
    usage-error JSON contract, optional Rust doc-comments, and live output contract."""
    prefix = _ctl_prefix(ctl_bin)

    # 1. Top-level `--help` and `ctl --help` must exit 0 and document pods/ps/logs/exec.
    top_help = registry.run([ctl_bin, "--help"], env=env, timeout_s=timeout_s)
    expect_eq(
        top_help.returncode,
        0,
        f"{ctl_bin} --help failed (rc={top_help.returncode}, stderr={top_help.stderr!r})",
    )
    ctl_help = registry.run(prefix + ["--help"], env=env, timeout_s=timeout_s)
    expect_eq(
        ctl_help.returncode,
        0,
        f"{' '.join(prefix)} --help failed (rc={ctl_help.returncode}, stderr={ctl_help.stderr!r})",
    )
    help_blob = f"{top_help.stdout}\n{ctl_help.stdout}"
    for sub in NATIVE_CTL_SUBCOMMANDS:
        expect(
            bool(re.search(rf"\b{re.escape(sub)}\b", help_blob)),
            f"rustkube ctl --help missing documented native inspection subcommand {sub!r}",
        )
    expect(
        "--runtime-socket" in help_blob or "rt.sock" in help_blob,
        "rustkube ctl --help must document native `--runtime-socket` / `rt.sock`",
    )

    # 2. Per-subcommand `--help` contract.
    sub_flag_reqs: dict[str, tuple[str, ...]] = {
        "pods": ("--runtime-socket", "-o"),
        "ps": ("--runtime-socket", "-o", "--all"),
        "logs": ("--runtime-socket", "--tail", "--timestamps"),
        "exec": ("--runtime-socket",),
    }
    for sub, req_flags in sub_flag_reqs.items():
        sh = registry.run(prefix + [sub, "--help"], env=env, timeout_s=timeout_s)
        expect_eq(
            sh.returncode,
            0,
            f"rustkube ctl {sub} --help failed (rc={sh.returncode}, stderr={sh.stderr!r})",
        )
        for fl in req_flags:
            expect(
                fl in sh.stdout,
                f"rustkube ctl {sub} --help missing documented flag {fl!r}",
            )

    # 3. Established `crates/rustkube/src/lib.rs` usage-error JSON contract:
    # exit code 2, empty stderr, single JSON object with ok=false and error.kind="usage".
    usage_res = registry.run(
        prefix + ["--unknown-gate-probe-flag", "-o", "json"],
        env=env,
        timeout_s=timeout_s,
    )
    expect_eq(
        usage_res.returncode,
        2,
        f"rustkube ctl usage error must exit 2 (got {usage_res.returncode})",
    )
    expect(
        not usage_res.stderr.strip(),
        f"rustkube ctl usage error with -o json must leave stderr empty (got {usage_res.stderr!r})",
    )
    usage_doc = parse_strict_json_object(usage_res.stdout, "rustkube ctl usage error -o json")
    expect_eq(usage_doc.get("ok"), False, "rustkube ctl usage error JSON 'ok'")
    err_obj = usage_doc.get("error")
    expect(isinstance(err_obj, dict), "rustkube ctl usage error JSON missing 'error' object")
    if isinstance(err_obj, dict):
        expect_eq(err_obj.get("kind"), "usage", "rustkube ctl usage error 'error.kind'")
        expect_eq(err_obj.get("exit_code"), 2, "rustkube ctl usage error 'error.exit_code'")

    # 4. Optional Rust CLI doc-comment verification.
    doc_check: dict[str, Any] | None = None
    if doc_source_paths:
        doc_check = validate_doc_comments_for_native_ctl(doc_source_paths)

    # 5. Live native-runtime inspection execution (pods/ps/logs/exec) when socket is provided.
    live_native: dict[str, Any] = {"executed": False}
    if native_socket_path is not None:
        # Never silently skip native logs/exec: a live socket without an attributed
        # native target is a hard error (run_live records the omission explicitly).
        expect(
            native_target is not None,
            "rustkube ctl native logs/exec verification requires a native target pod "
            "(--native-pod-name/--native-pod-uid); refusing to skip silently",
        )
        verify_unix_socket_fs(
            native_socket_path, require_stream=False, label="native runtime socket"
        )
        pods_res = registry.run(
            prefix + ["pods", "--runtime-socket", native_socket_path, "-o", "json"],
            env=env,
            timeout_s=timeout_s,
        )
        expect_eq(
            pods_res.returncode,
            0,
            f"rustkube ctl pods failed (rc={pods_res.returncode}, stderr={pods_res.stderr!r})",
        )
        pods_doc = parse_strict_json_object(pods_res.stdout, "rustkube ctl pods -o json")
        expect_eq(pods_doc.get("ok"), True, "rustkube ctl pods JSON 'ok'")
        items = pods_doc.get("items")
        expect(isinstance(items, list), "rustkube ctl pods JSON missing 'items' list")

        ps_res = registry.run(
            prefix + ["ps", "--all", "--runtime-socket", native_socket_path, "-o", "json"],
            env=env,
            timeout_s=timeout_s,
        )
        expect_eq(
            ps_res.returncode,
            0,
            f"rustkube ctl ps failed (rc={ps_res.returncode}, stderr={ps_res.stderr!r})",
        )
        ps_doc = parse_strict_json_object(ps_res.stdout, "rustkube ctl ps -o json")
        expect_eq(ps_doc.get("ok"), True, "rustkube ctl ps JSON 'ok'")
        containers = ps_doc.get("containers")
        expect(isinstance(containers, list), "rustkube ctl ps JSON missing 'containers' list")

        matched_native_cid: str | None = None
        if native_target is not None:
            pod_hits = [
                sb
                for sb in items
                if isinstance(sb, dict)
                and sb.get("pod_uid") == native_target.uid
                and sb.get("name") == native_target.name
                and sb.get("namespace") == native_target.namespace
                and sb.get("ready") is True
            ]
            expect(
                len(pod_hits) == 1,
                f"rustkube ctl pods: expected 1 Ready native sandbox for "
                f"{native_target.namespace}/{native_target.name} ({native_target.uid}), "
                f"found {len(pod_hits)}",
            )
            c_hits = [
                c
                for c in containers
                if isinstance(c, dict)
                and c.get("pod_uid") == native_target.uid
                and c.get("name") == native_target.container_name
                and str(c.get("state", "")).lower() in ("running", "container_running")
                and isinstance(c.get("id"), str)
                and bool(c.get("id"))
            ]
            expect(
                len(c_hits) == 1,
                f"rustkube ctl ps: expected 1 Running native container "
                f"{native_target.container_name!r} for pod {native_target.uid}, found {len(c_hits)}",
            )
            matched_native_cid = str(c_hits[0]["id"])

            # Verify native `rustkube ctl logs` (full, --tail, -t, --tail -t)
            full_logs = registry.run(
                prefix + ["logs", "--runtime-socket", native_socket_path, matched_native_cid],
                env=env,
                timeout_s=timeout_s,
            )
            expect_eq(full_logs.returncode, 0, f"rustkube ctl logs failed: {full_logs.stderr!r}")
            tail_logs = registry.run(
                prefix
                + [
                    "logs",
                    "--runtime-socket",
                    native_socket_path,
                    "--tail",
                    str(tail_n),
                    matched_native_cid,
                ],
                env=env,
                timeout_s=timeout_s,
            )
            expect_eq(tail_logs.returncode, 0, f"rustkube ctl logs --tail failed: {tail_logs.stderr!r}")
            ts_logs = registry.run(
                prefix
                + [
                    "logs",
                    "--runtime-socket",
                    native_socket_path,
                    "--timestamps",
                    matched_native_cid,
                ],
                env=env,
                timeout_s=timeout_s,
            )
            expect_eq(ts_logs.returncode, 0, f"rustkube ctl logs -t failed: {ts_logs.stderr!r}")
            tail_ts_logs = registry.run(
                prefix
                + [
                    "logs",
                    "--runtime-socket",
                    native_socket_path,
                    "--tail",
                    str(tail_n),
                    "--timestamps",
                    matched_native_cid,
                ],
                env=env,
                timeout_s=timeout_s,
            )
            expect_eq(
                tail_ts_logs.returncode,
                0,
                f"rustkube ctl logs --tail -t failed: {tail_ts_logs.stderr!r}",
            )
            validate_logs_output(
                full_stdout=full_logs.stdout,
                full_stderr=full_logs.stderr,
                tail_stdout=tail_logs.stdout,
                tail_stderr=tail_logs.stderr,
                ts_stdout=ts_logs.stdout,
                ts_stderr=ts_logs.stderr,
                tail_ts_stdout=tail_ts_logs.stdout,
                tail_ts_stderr=tail_ts_logs.stderr,
                expected_lines=expected_log_lines,
                tail_n=tail_n,
                label="rustkube ctl logs",
            )

            # Verify native `rustkube ctl exec` (exit 0, exit 42, stdout/stderr separation, bogus ID)
            ok_cmd = (
                f"printf '%s\\n' '{DEFAULT_EXEC_OUT_MARKER}'; "
                f"printf '%s\\n' '{DEFAULT_EXEC_ERR_MARKER}' >&2"
            )
            fail_cmd = (
                f"printf '%s\\n' '{DEFAULT_EXEC_FAIL_OUT}'; "
                f"printf '%s\\n' '{DEFAULT_EXEC_FAIL_ERR}' >&2; "
                f"exit {DEFAULT_EXEC_FAIL_CODE}"
            )
            exec_ok = registry.run(
                prefix
                + ["exec", "--runtime-socket", native_socket_path, matched_native_cid, "--", "sh", "-c", ok_cmd],
                env=env,
                timeout_s=timeout_s,
            )
            exec_fail = registry.run(
                prefix
                + ["exec", "--runtime-socket", native_socket_path, matched_native_cid, "--", "sh", "-c", fail_cmd],
                env=env,
                timeout_s=timeout_s,
            )
            exec_bogus = registry.run(
                prefix
                + ["exec", "--runtime-socket", native_socket_path, "nonexistent-native-cid", "--", "true"],
                env=env,
                timeout_s=timeout_s,
            )
            validate_exec_results(
                ok_res=exec_ok,
                fail_res=exec_fail,
                bogus_res=exec_bogus,
                out_marker=DEFAULT_EXEC_OUT_MARKER,
                err_marker=DEFAULT_EXEC_ERR_MARKER,
                fail_out_marker=DEFAULT_EXEC_FAIL_OUT,
                fail_err_marker=DEFAULT_EXEC_FAIL_ERR,
                expected_fail_code=DEFAULT_EXEC_FAIL_CODE,
                label="rustkube ctl exec",
            )

        expect(
            bool(matched_native_cid),
            "rustkube ctl native verification did not attribute a native container",
        )
        live_native = {
            "executed": True,
            "sandbox_count": len(items),
            "container_count": len(containers),
            "matched_container_id": matched_native_cid,
            "logs_verified": True,
            "exec_verified": True,
        }

    return {
        "help_verified": True,
        "usage_error_json_verified": True,
        "doc_comments": doc_check,
        "live_native": live_native,
    }


# ---------------------------------------------------------------------------
# Deterministic Cleanup Ledger & Optional Kubernetes API Pod Driver
# ---------------------------------------------------------------------------


# Create-POST outcomes recorded per pending pod entry.
POST_OUTCOME_AMBIGUOUS = "ambiguous"  # sent (or maybe sent); no definitive answer
POST_OUTCOME_NOT_SENT = "not-sent"  # TCP connect refused: request never left
POST_OUTCOME_REJECTED = "rejected"  # definitive failure `Status` (nothing created)
# Validated 2xx create response: the pod was persisted, but its claimed UID
# stays UNCONFIRMED (pending entry kept) until the first GET agrees.
POST_OUTCOME_CREATED = "created"
# The first GET (or teardown's label reconcile) contradicted the create
# response's UID: never definitive, the entry stays unresolved (Astra R4 P1-1).
POST_OUTCOME_CONTRADICTED = "contradicted"
POST_OUTCOMES_DEFINITIVE = frozenset(
    {POST_OUTCOME_NOT_SENT, POST_OUTCOME_REJECTED, POST_OUTCOME_CREATED}
)
# HTTP codes whose failure `Status` proves the create was NOT persisted. 5xx
# (incl. 500 etcd timeouts / 504) and transport errors stay ambiguous.
CREATE_DEFINITIVE_FAILURE_CODES = frozenset({400, 401, 403, 404, 405, 409, 413, 415, 422, 429})


@dataclasses.dataclass
class CleanupLedger:
    """Tracks ONLY resources owned/created by this harness run (never foreign ones)."""

    container_ids: list[str] = dataclasses.field(default_factory=list)
    sandbox_ids: list[str] = dataclasses.field(default_factory=list)
    pods: list[tuple[str, str, str]] = dataclasses.field(default_factory=list)  # (ns, name, uid)
    # (ns, name, run-label value) recorded BEFORE the create POST is sent so an
    # ambiguous/interrupted create is reconciled by its unique per-run label.
    pending_pods: list[tuple[str, str, str]] = dataclasses.field(default_factory=list)
    # pending entry -> monotonic time its create POST was (about to be) sent.
    pending_since: dict[tuple[str, str, str], float] = dataclasses.field(default_factory=dict)
    # pending entry -> server-side outcome of its create POST. Only a
    # DEFINITIVE outcome (see `POST_OUTCOMES_DEFINITIVE`) lets settled absence
    # retire the entry; an ambiguous POST (transport error, no/garbled
    # response, 5xx) is never certified as "cleanly absent" (Astra R3 P1-6).
    pending_outcome: dict[tuple[str, str, str], str] = dataclasses.field(default_factory=dict)
    # pending entry -> UID claimed by a validated 2xx create response, awaiting
    # confirmation by the first GET (Astra R4 P1-1).
    pending_create_uid: dict[tuple[str, str, str], str] = dataclasses.field(default_factory=dict)
    # pending entry -> UID actually observed when it contradicted the claim.
    contradicted_uid: dict[tuple[str, str, str], str | None] = dataclasses.field(default_factory=dict)

    def record_pending_pod(self, namespace: str, name: str, run_label: str) -> None:
        entry = (namespace, name, run_label)
        if entry not in self.pending_pods:
            self.pending_pods.append(entry)
        self.pending_since[entry] = time.monotonic()
        self.pending_outcome[entry] = POST_OUTCOME_AMBIGUOUS

    def set_post_outcome(self, namespace: str, name: str, run_label: str, outcome: str) -> None:
        entry = (namespace, name, run_label)
        if entry in self.pending_pods:
            self.pending_outcome[entry] = outcome

    def post_outcome_definitive(self, entry: tuple[str, str, str]) -> bool:
        return self.pending_outcome.get(entry, POST_OUTCOME_AMBIGUOUS) in POST_OUTCOMES_DEFINITIVE

    def retire_pending_pod(self, namespace: str, name: str, run_label: str) -> None:
        """The create is resolved (UID recorded, or absence proven)."""
        entry = (namespace, name, run_label)
        if entry in self.pending_pods:
            self.pending_pods.remove(entry)
        self.pending_since.pop(entry, None)
        self.pending_outcome.pop(entry, None)
        self.pending_create_uid.pop(entry, None)
        self.contradicted_uid.pop(entry, None)

    def note_create_response(self, namespace: str, name: str, run_label: str, uid: str) -> None:
        """A validated 2xx create response claims `uid`. The pod is recorded
        for deletion, but the pending run-label entry is KEPT (outcome
        `created`) until the first GET confirms the same UID (Astra R4 P1-1)."""
        entry = (namespace, name, run_label)
        self.record_pod(namespace, name, uid)
        if entry in self.pending_pods:
            self.pending_create_uid[entry] = uid
            self.pending_outcome[entry] = POST_OUTCOME_CREATED

    def confirm_created_pod(self, namespace: str, name: str, run_label: str, uid: str) -> bool:
        """First GET agrees with the create response: retire the pending entry.
        Returns False (nothing retired) unless `uid` is the claimed UID."""
        entry = (namespace, name, run_label)
        if self.pending_create_uid.get(entry) != uid:
            return False
        self.retire_pending_pod(namespace, name, run_label)
        return True

    def create_unconfirmed(self, namespace: str, name: str, run_label: str) -> bool:
        return (namespace, name, run_label) in self.pending_create_uid

    def mark_create_contradicted(
        self, namespace: str, name: str, run_label: str, claimed: str | None, observed: str | None
    ) -> None:
        """The create response's claimed UID was contradicted by an observed
        pod. The claimed UID is untrusted: it is dropped from the deletion
        set (deleting/"proving" it would certify the wrong object) and the
        pending run-label entry stays UNRESOLVED (outcome `contradicted`)."""
        entry = (namespace, name, run_label)
        if claimed is not None and (namespace, name, claimed) in self.pods:
            self.pods.remove((namespace, name, claimed))
        if entry not in self.pending_pods:
            self.pending_pods.append(entry)
        if claimed is not None:
            self.pending_create_uid[entry] = claimed
        self.contradicted_uid[entry] = observed
        self.pending_outcome[entry] = POST_OUTCOME_CONTRADICTED

    def record_container(self, cid: str) -> None:
        if cid and cid not in self.container_ids:
            self.container_ids.append(cid)

    def record_sandbox(self, sid: str) -> None:
        if sid and sid not in self.sandbox_ids:
            self.sandbox_ids.append(sid)

    def record_pod(self, namespace: str, name: str, uid: str) -> None:
        entry = (namespace, name, uid)
        if entry not in self.pods:
            self.pods.append(entry)


def _extract_nullable_list(doc: dict[str, Any], key: str, context: str) -> list[Any]:
    """Read a JSON list field that Go `crictl` may serialize as `null` or omit when empty."""
    if key not in doc or doc[key] is None:
        return []
    val = doc[key]
    expect(isinstance(val, list), f"{context}: {key!r} must be a list or null, got {type(val).__name__}")
    return val


def cleanup_cri_ledger(
    crictl_bin: str,
    runtime_endpoint: str,
    ledger: CleanupLedger,
    registry: ProcessRegistry,
    *,
    config_path: str,
    env: dict[str, str] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    """Deterministically stop & remove ONLY harness-owned containers/sandboxes
    and verify via read-back that none survive."""
    removed_containers: list[str] = []
    removed_sandboxes: list[str] = []
    errors: list[str] = []

    for cid in list(ledger.container_ids):
        stop_res = registry.run(
            _crictl_argv(crictl_bin, config_path, runtime_endpoint, "stop", cid),
            env=env,
            timeout_s=timeout_s,
        )
        if stop_res.returncode != 0 and "not found" not in stop_res.stderr.lower():
            errors.append(f"crictl stop {cid} failed (rc={stop_res.returncode}): {stop_res.stderr.strip()}")
        rm_res = registry.run(
            _crictl_argv(crictl_bin, config_path, runtime_endpoint, "rm", cid),
            env=env,
            timeout_s=timeout_s,
        )
        if rm_res.returncode != 0 and "not found" not in rm_res.stderr.lower():
            errors.append(f"crictl rm {cid} failed (rc={rm_res.returncode}): {rm_res.stderr.strip()}")
        else:
            removed_containers.append(cid)

    for sid in list(ledger.sandbox_ids):
        stopp_res = registry.run(
            _crictl_argv(crictl_bin, config_path, runtime_endpoint, "stopp", sid),
            env=env,
            timeout_s=timeout_s,
        )
        if stopp_res.returncode != 0 and "not found" not in stopp_res.stderr.lower():
            errors.append(f"crictl stopp {sid} failed (rc={stopp_res.returncode}): {stopp_res.stderr.strip()}")
        rmp_res = registry.run(
            _crictl_argv(crictl_bin, config_path, runtime_endpoint, "rmp", sid),
            env=env,
            timeout_s=timeout_s,
        )
        if rmp_res.returncode != 0 and "not found" not in rmp_res.stderr.lower():
            errors.append(f"crictl rmp {sid} failed (rc={rmp_res.returncode}): {rmp_res.stderr.strip()}")
        else:
            removed_sandboxes.append(sid)

    # Read-back verification: ensure no recorded container or sandbox survived.
    if ledger.container_ids:
        ps_check = registry.run(
            _crictl_argv(crictl_bin, config_path, runtime_endpoint, "ps", "-a", "-o", "json"),
            env=env,
            timeout_s=timeout_s,
        )
        if ps_check.returncode != 0:
            errors.append(f"post-cleanup crictl ps failed (rc={ps_check.returncode})")
        else:
            try:
                doc = parse_strict_json_object(ps_check.stdout, "post-cleanup crictl ps")
                items = _extract_nullable_list(doc, "containers", "post-cleanup crictl ps")
                remaining = {c.get("id") for c in items if isinstance(c, dict)}
                for cid in ledger.container_ids:
                    if cid in remaining:
                        errors.append(f"cleanup leak: container {cid} still present after rm")
            except GateError as exc:
                errors.append(f"post-cleanup crictl ps parse failed: {exc}")

    if ledger.sandbox_ids:
        pods_check = registry.run(
            _crictl_argv(crictl_bin, config_path, runtime_endpoint, "pods", "-o", "json"),
            env=env,
            timeout_s=timeout_s,
        )
        if pods_check.returncode != 0:
            errors.append(f"post-cleanup crictl pods failed (rc={pods_check.returncode})")
        else:
            try:
                doc = parse_strict_json_object(pods_check.stdout, "post-cleanup crictl pods")
                items_sb = _extract_nullable_list(doc, "items", "post-cleanup crictl pods")
                remaining_sb = {sb.get("id") for sb in items_sb if isinstance(sb, dict)}
                for sid in ledger.sandbox_ids:
                    if sid in remaining_sb:
                        errors.append(f"cleanup leak: sandbox {sid} still present after rmp")
            except GateError as exc:
                errors.append(f"post-cleanup crictl pods parse failed: {exc}")

    return {
        "removed_containers": removed_containers,
        "removed_sandboxes": removed_sandboxes,
        "errors": errors,
        "ok": len(errors) == 0,
    }


class _YamlLine:
    __slots__ = ("indent", "text", "lineno")

    def __init__(self, indent: int, text: str, lineno: int) -> None:
        self.indent = indent
        self.text = text
        self.lineno = lineno


def _yaml_strip_comment(text: str) -> str:
    """Strip a trailing ` #` comment outside quotes."""
    quote: str | None = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote is None:
            if ch in ("'", '"'):
                quote = ch
            elif ch == "#" and (i == 0 or text[i - 1] in (" ", "\t")):
                return text[:i].rstrip()
        elif quote == "'" and ch == "'":
            if i + 1 < len(text) and text[i + 1] == "'":
                i += 1
            else:
                quote = None
        elif quote == '"':
            if ch == "\\":
                i += 1
            elif ch == '"':
                quote = None
        i += 1
    return text.rstrip()


def _yaml_scalar(raw: str, ctx: str) -> Any:
    v = raw.strip()
    if v in ("", "~", "null", "Null", "NULL"):
        return None
    if v == "{}":
        return {}
    if v == "[]":
        return []
    if v.startswith('"'):
        expect(v.endswith('"') and len(v) >= 2, f"{ctx}: unterminated double-quoted scalar")
        try:
            out = json.loads(v)
        except json.JSONDecodeError as exc:
            raise GateError(f"{ctx}: unsupported double-quoted scalar: {exc}") from exc
        expect(isinstance(out, str), f"{ctx}: invalid double-quoted scalar")
        return out
    if v.startswith("'"):
        expect(v.endswith("'") and len(v) >= 2, f"{ctx}: unterminated single-quoted scalar")
        return v[1:-1].replace("''", "'")
    expect(
        v[0] not in "|>&*!{[%@`",
        f"{ctx}: unsupported YAML construct {v[:16]!r} (block scalars, anchors, tags, flow collections)",
    )
    return v


def _yaml_split_key(text: str, ctx: str) -> tuple[str, str] | None:
    """Split `key: value` / `key:`; returns None when `text` is not a mapping entry."""
    if text.startswith(("'", '"')):
        q = text[0]
        end = text.find(q, 1)
        expect(end > 0, f"{ctx}: unterminated quoted key")
        key = text[1:end]
        rest = text[end + 1 :]
        expect(rest.startswith(":"), f"{ctx}: quoted key not followed by ':'")
        return key, rest[1:]
    if text.endswith(":"):
        return text[:-1].strip(), ""
    idx = text.find(": ")
    if idx < 0:
        return None
    return text[:idx].strip(), text[idx + 2 :]


def _yaml_parse_block(lines: list[_YamlLine], pos: int, indent: int, ctx: str) -> tuple[Any, int]:
    first = lines[pos]
    if first.text == "-" or first.text.startswith("- "):
        seq: list[Any] = []
        while pos < len(lines) and lines[pos].indent == indent and (
            lines[pos].text == "-" or lines[pos].text.startswith("- ")
        ):
            ln = lines[pos]
            body = ln.text[1:].lstrip(" ")
            if not body:
                pos += 1
                expect(
                    pos < len(lines) and lines[pos].indent > indent,
                    f"{ctx}:{ln.lineno}: empty sequence item",
                )
                item, pos = _yaml_parse_block(lines, pos, lines[pos].indent, ctx)
                seq.append(item)
                continue
            child_indent = indent + (len(ln.text) - len(body))
            if _yaml_split_key(body, f"{ctx}:{ln.lineno}") is not None:
                lines[pos] = _YamlLine(child_indent, body, ln.lineno)
                item, pos = _yaml_parse_block(lines, pos, child_indent, ctx)
            else:
                item = _yaml_scalar(body, f"{ctx}:{ln.lineno}")
                pos += 1
            seq.append(item)
        return seq, pos

    mapping: dict[str, Any] = {}
    while pos < len(lines) and lines[pos].indent == indent:
        ln = lines[pos]
        lctx = f"{ctx}:{ln.lineno}"
        expect(
            not (ln.text == "-" or ln.text.startswith("- ")),
            f"{lctx}: sequence item where mapping entry expected",
        )
        kv = _yaml_split_key(ln.text, lctx)
        expect(kv is not None, f"{lctx}: expected 'key: value', got {ln.text!r}")
        if kv is None:
            raise GateError("unreachable")
        key, val = kv
        expect(bool(key), f"{lctx}: empty mapping key")
        expect(key not in mapping, f"{lctx}: duplicate mapping key {key!r}")
        pos += 1
        if val.strip():
            mapping[key] = _yaml_scalar(val, lctx)
            continue
        if pos < len(lines) and (
            lines[pos].indent > indent
            or (
                lines[pos].indent == indent
                and (lines[pos].text == "-" or lines[pos].text.startswith("- "))
            )
        ):
            mapping[key], pos = _yaml_parse_block(lines, pos, lines[pos].indent, ctx)
        else:
            mapping[key] = None
    expect(
        pos >= len(lines) or lines[pos].indent < indent,
        f"{ctx}:{lines[pos].lineno if pos < len(lines) else '?'}: inconsistent indentation",
    )
    return mapping, pos


def parse_yaml_subset(text: str, ctx: str = "yaml") -> Any:
    """Fail-closed, pure-stdlib parser for the block-YAML subset used by
    kubeconfig files (nested mappings, `- ` sequences, plain/quoted scalars).
    Anything else (anchors, tags, block scalars, flow collections, tabs,
    multiple documents, duplicate keys) is rejected rather than misread."""
    lines: list[_YamlLine] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        body = raw.rstrip()
        if not body.strip() or body.lstrip().startswith("#"):
            continue
        if lineno == 1 and body.strip() == "---":
            continue
        stripped = body.lstrip(" ")
        expect(not stripped.startswith("\t"), f"{ctx}:{lineno}: tab indentation is not supported")
        expect(body.strip() not in ("---", "..."), f"{ctx}:{lineno}: multi-document YAML rejected")
        text_part = _yaml_strip_comment(stripped)
        if not text_part:
            continue
        lines.append(_YamlLine(len(body) - len(stripped), text_part, lineno))
    expect(bool(lines), f"{ctx}: empty document")
    doc, pos = _yaml_parse_block(lines, 0, lines[0].indent, ctx)
    expect(pos == len(lines), f"{ctx}:{lines[pos].lineno if pos < len(lines) else '?'}: trailing content")
    return doc


_KUBECONFIG_CLUSTER_KEYS = ("server", "certificate-authority", "certificate-authority-data")
_KUBECONFIG_USER_KEYS = (
    "client-certificate",
    "client-certificate-data",
    "client-key",
    "client-key-data",
    "token",
)
_KUBECONFIG_FILE_KEYS = ("certificate-authority", "client-certificate", "client-key")
_KUBECONFIG_CONTEXT_KEYS = ("cluster", "user", "namespace")
# Fields that may appear but carry no effect on identity/transport when false.
_KUBECONFIG_FALSE_OK_KEYS = ("insecure-skip-tls-verify", "disable-compression")


def _reject_unsupported_kubeconfig_fields(
    body: dict[str, Any], allowed: tuple[str, ...], kind: str, name: str, path: Path
) -> None:
    """Fail closed on ANY field this minimal client would otherwise silently
    ignore. Ignoring e.g. `as`/`as-groups`/`as-uid`/`as-user-extra`
    (impersonation), `exec`/`auth-provider`/`tokenFile`/`username`/`password`
    (credential plugins), or `proxy-url`/`tls-server-name` (transport) would
    silently change the EFFECTIVE identity or endpoint of every API request."""
    for key in sorted(body):
        if key in allowed:
            continue
        val = body[key]
        if key in _KUBECONFIG_FALSE_OK_KEYS and (val is False or val == "false" or val is None):
            continue
        raise GateError(
            f"kubeconfig {path}: unsupported {kind} field {key!r} in {kind} {name!r} "
            "(would silently change effective identity/transport; refusing before any API request)"
        )


def _kubeconfig_named(doc: dict[str, Any], section: str, inner: str, name: str, path: Path) -> dict[str, Any]:
    entries = doc.get(section)
    expect(
        isinstance(entries, list),
        f"kubeconfig {path}: {section!r} must be a list",
    )
    hits = []
    for idx, ent in enumerate(entries or []):
        expect(isinstance(ent, dict), f"kubeconfig {path}: {section}[{idx}] must be a mapping")
        expect(
            isinstance(ent.get("name"), str) and bool(ent["name"]),
            f"kubeconfig {path}: {section}[{idx}] missing 'name'",
        )
        if ent["name"] == name:
            hits.append(ent)
    expect(len(hits) != 0, f"kubeconfig {path}: {section[:-1]} {name!r} not found (unresolved)")
    expect(len(hits) == 1, f"kubeconfig {path}: {section[:-1]} {name!r} is ambiguous ({len(hits)} entries)")
    body = hits[0].get(inner)
    expect(isinstance(body, dict), f"kubeconfig {path}: {section[:-1]} {name!r} missing {inner!r} mapping")
    return body


def resolve_kubeconfig(doc: Any, path: Path) -> dict[str, str]:
    """Resolve `current-context` -> its context's `cluster` and `user` entries.
    Missing/empty/ambiguous/unresolved references are rejected (never index 0)."""
    expect(isinstance(doc, dict), f"kubeconfig {path}: top level must be a mapping")
    cc = doc.get("current-context")
    expect(
        isinstance(cc, str) and bool(cc.strip()),
        f"kubeconfig {path}: missing/empty 'current-context' (refusing to guess a cluster)",
    )
    ctx = _kubeconfig_named(doc, "contexts", "context", cc, path)
    cluster_name = ctx.get("cluster")
    user_name = ctx.get("user")
    expect(
        isinstance(cluster_name, str) and bool(cluster_name),
        f"kubeconfig {path}: context {cc!r} missing 'cluster'",
    )
    expect(
        isinstance(user_name, str) and bool(user_name),
        f"kubeconfig {path}: context {cc!r} missing 'user'",
    )
    cluster = _kubeconfig_named(doc, "clusters", "cluster", str(cluster_name), path)
    user = _kubeconfig_named(doc, "users", "user", str(user_name), path)
    _reject_unsupported_kubeconfig_fields(ctx, _KUBECONFIG_CONTEXT_KEYS, "context", cc, path)
    _reject_unsupported_kubeconfig_fields(
        cluster, _KUBECONFIG_CLUSTER_KEYS, "cluster", str(cluster_name), path
    )
    _reject_unsupported_kubeconfig_fields(user, _KUBECONFIG_USER_KEYS, "user", str(user_name), path)
    out: dict[str, str] = {
        "context": cc,
        "cluster-name": str(cluster_name),
        "user-name": str(user_name),
        "kubeconfig-path": str(path),
    }
    for src, keys in ((cluster, _KUBECONFIG_CLUSTER_KEYS), (user, _KUBECONFIG_USER_KEYS)):
        for k in keys:
            v = src.get(k)
            if v is None:
                continue
            expect(isinstance(v, str) and bool(v), f"kubeconfig {path}: {k!r} must be a non-empty string")
            if k in _KUBECONFIG_FILE_KEYS and not os.path.isabs(str(v)):
                v = str(path.parent / str(v))
            out[k] = str(v)
    expect(
        "server" in out,
        f"kubeconfig {path}: cluster {cluster_name!r} missing 'server' URL",
    )
    _check_client_credential_shape(out, path, str(user_name))
    return out


def _check_client_credential_shape(cfg: dict[str, str], path: Path, user_name: str) -> None:
    """Client TLS credentials are resolved INDEPENDENTLY (Astra R3 P1-9): the
    certificate from `client-certificate-data` OR `client-certificate`, the key
    from `client-key-data` OR `client-key` (any inline/file mix). Both sources
    for one half are ambiguous; a certificate without a key (or vice versa)
    would silently drop the identity. Both are rejected before any request."""
    for half, data_key, file_key in (
        ("certificate", "client-certificate-data", "client-certificate"),
        ("key", "client-key-data", "client-key"),
    ):
        expect(
            not (data_key in cfg and file_key in cfg),
            f"kubeconfig {path}: user {user_name!r} sets both {data_key!r} and {file_key!r} "
            f"(ambiguous client {half}; refusing before any API request)",
        )
    has_cert = "client-certificate-data" in cfg or "client-certificate" in cfg
    has_key = "client-key-data" in cfg or "client-key" in cfg
    expect(
        has_cert == has_key,
        f"kubeconfig {path}: user {user_name!r} has a client "
        f"{'certificate without a key' if has_cert else 'key without a certificate'} "
        "(half-specified credentials would be silently dropped; refusing before any API request)",
    )


def _parse_simple_kubeconfig(path: Path) -> dict[str, str]:
    """Pure-stdlib kubeconfig loader (JSON or block-YAML subset) honoring
    `current-context`. JSON duplicate keys at any depth are rejected."""
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        doc: Any = parse_strict_json_object(stripped, f"kubeconfig {path}")
    else:
        doc = parse_yaml_subset(text, f"kubeconfig {path}")
    return resolve_kubeconfig(doc, path)


def _materialize_inline_credential(workdir: PinnedWorkDir, prefix: str, b64: str) -> str:
    """Write a base64 kubeconfig `*-data` credential into a fresh `0600` file
    (`openat` + `O_CREAT|O_EXCL|O_NOFOLLOW`) in the pinned workdir."""
    fname = f"{prefix}-{secrets.token_hex(4)}.pem"
    data = base64.b64decode(b64)
    excl = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd_w = os.open(fname, excl, 0o600, dir_fd=workdir.fd)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd_w, view[written:])
    finally:
        os.close(fd_w)
    return str(workdir.path / fname)


def _resolve_client_cert_pair(cfg: dict[str, str], workdir: PinnedWorkDir) -> tuple[str, str] | None:
    """Resolve the client certificate and key INDEPENDENTLY (inline `*-data`
    materialized into the pinned workdir, or the file path as given), so EVERY
    accepted pairing (data+data, file+file, data+file, file+data) reaches
    `load_cert_chain`. Returns None only when neither is configured; a
    half-specified or ambiguous pairing raises `GateError` (Astra R3 P1-9)."""
    _check_client_credential_shape(cfg, Path(str(cfg.get("kubeconfig-path", "kubeconfig"))), str(cfg.get("user-name")))
    if "client-certificate-data" not in cfg and "client-certificate" not in cfg:
        return None
    if "client-certificate-data" in cfg:
        certfile = _materialize_inline_credential(workdir, "kc-cert", cfg["client-certificate-data"])
    else:
        certfile = cfg["client-certificate"]
    if "client-key-data" in cfg:
        keyfile = _materialize_inline_credential(workdir, "kc-key", cfg["client-key-data"])
    else:
        keyfile = cfg["client-key"]
    if "client-certificate-data" in cfg or "client-key-data" in cfg:
        workdir.verify_pinned()
    return certfile, keyfile


class MinimalKubeClient:
    """Minimal stdlib HTTPS Kubernetes client for live-mode test pod create/get/delete."""

    def __init__(self, kubeconfig_path: Path, workdir: PinnedWorkDir) -> None:
        cfg = _parse_simple_kubeconfig(kubeconfig_path)
        self.context = cfg.get("context")
        parsed = urlsplit(cfg["server"])
        expect(
            parsed.scheme == "https" and bool(parsed.hostname),
            f"kubeconfig server must be https://...: {cfg['server']!r}",
        )
        expect(
            not parsed.query and not parsed.fragment,
            f"kubeconfig server URL must not contain query/fragment: {cfg['server']!r}",
        )
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 443
        self.base_path = parsed.path.rstrip("/")
        self.token = cfg.get("token")

        ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
        if "certificate-authority-data" in cfg:
            ca_pem = base64.b64decode(cfg["certificate-authority-data"]).decode("utf-8")
            ctx.load_verify_locations(cadata=ca_pem)
        elif "certificate-authority" in cfg:
            ctx.load_verify_locations(cafile=cfg["certificate-authority"])

        pair = _resolve_client_cert_pair(cfg, workdir)
        if pair is not None:
            certfile, keyfile = pair
            ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
        self.ssl_ctx = ctx

    def request(
        self, method: str, api_path: str, body: dict[str, Any] | None = None, timeout_s: float = 15.0
    ) -> tuple[int, dict[str, Any]]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        raw_body: bytes | None = None
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn = http.client.HTTPSConnection(
            self.host, self.port, timeout=timeout_s, context=self.ssl_ctx
        )
        try:
            full_path = f"{self.base_path}{api_path}"
            conn.request(method, full_path, body=raw_body, headers=headers)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8", errors="replace")
            parsed = parse_strict_json_object(data, f"{method} {api_path}") if data.strip() else {}
            return resp.status, parsed
        finally:
            conn.close()


GATE_LABEL = "rustkube.io/gate"
GATE_RUN_LABEL = "rustkube.io/gate-run"


def _is_failure_status(code: int, doc: Any) -> bool:
    """An AFFIRMATIVE, internally consistent Kubernetes failure `Status`
    (Astra R4 P1-3): `kind == "Status"`, `apiVersion` (if present) `"v1"`, an
    EXPLICIT `status == "Failure"` (never defaulted when missing; `"Success"`
    is rejected), and an `int` (not `bool`) `code` equal to the HTTP status."""
    if not isinstance(doc, dict):
        return False
    return (
        doc.get("kind") == "Status"
        and doc.get("apiVersion", "v1") == "v1"
        and "status" in doc
        and doc["status"] == "Failure"
        and type(doc.get("code")) is int
        and doc.get("code") == code
    )


def _is_definitive_create_failure(code: int, doc: Any) -> bool:
    """A create response PROVES nothing was persisted only for an affirmative
    failure `Status` (`_is_failure_status`) with a 4xx code in
    `CREATE_DEFINITIVE_FAILURE_CODES`."""
    return code in CREATE_DEFINITIVE_FAILURE_CODES and _is_failure_status(code, doc)


def _validate_created_pod(doc: Any, namespace: str, name: str, run_label: str) -> str:
    """Validate a 2xx create response BEFORE retiring the pending entry
    (Astra R3 P1-5): `kind == "Pod"`, exact `metadata.namespace` and
    `metadata.name`, a non-empty `str` `metadata.uid`, and exact gate + run
    labels. Returns the UID; raises `GateError` on any mismatch."""
    ctx = f"create response for test pod {namespace}/{name}"
    expect(isinstance(doc, dict), f"{ctx}: not a JSON object")
    expect(doc.get("kind") == "Pod", f"{ctx}: kind {doc.get('kind')!r} is not 'Pod'")
    meta = doc.get("metadata")
    expect(isinstance(meta, dict), f"{ctx}: missing metadata")
    expect(
        meta.get("namespace") == namespace,
        f"{ctx}: metadata.namespace {meta.get('namespace')!r} != {namespace!r}",
    )
    expect(meta.get("name") == name, f"{ctx}: metadata.name {meta.get('name')!r} != {name!r}")
    uid = meta.get("uid")
    expect(isinstance(uid, str) and bool(uid.strip()), f"{ctx}: missing metadata.uid")
    labels = meta.get("labels")
    expect(isinstance(labels, dict), f"{ctx}: missing metadata.labels")
    expect(
        labels.get(GATE_LABEL) == GATE_ID and labels.get(GATE_RUN_LABEL) == run_label,
        f"{ctx}: gate/run labels {labels.get(GATE_LABEL)!r}/{labels.get(GATE_RUN_LABEL)!r} "
        f"!= {GATE_ID!r}/{run_label!r}",
    )
    return str(uid)


def create_gate_test_pod(
    client: Any,
    ledger: CleanupLedger,
    guard: SignalGuard,
    *,
    namespace: str,
    name: str,
    run_label: str,
    pod_spec: dict[str, Any],
    timeout_s: float,
    poll_s: float = 0.5,
) -> dict[str, Any]:
    """Create the gate test pod and wait for `Running`.

    The unique per-run label is recorded in the ledger BEFORE the POST is sent,
    and the POST + UID extraction + ledger registration run with signals
    deferred, so neither SIGTERM nor a failed/garbled response can orphan a pod:
    teardown reconciles any pending entry by its run label."""
    labels = pod_spec.get("metadata", {}).get("labels", {})
    expect_eq(labels.get(GATE_RUN_LABEL), run_label, "test pod spec run label")
    ledger.record_pending_pod(namespace, name, run_label)
    with guard.defer():
        try:
            code, created = client.request(
                "POST", f"/api/v1/namespaces/{namespace}/pods", pod_spec, timeout_s=timeout_s
            )
        except ConnectionRefusedError:
            # TCP connect refused: the request never reached the server.
            ledger.set_post_outcome(namespace, name, run_label, POST_OUTCOME_NOT_SENT)
            raise
        if code not in (200, 201):
            if _is_definitive_create_failure(code, created):
                ledger.set_post_outcome(namespace, name, run_label, POST_OUTCOME_REJECTED)
            raise GateError(f"failed to create test pod {namespace}/{name}: HTTP {code} {created}")
        # A 2xx is only trusted once it provably describes OUR pod; otherwise
        # the pending entry stays active for teardown reconciliation. Even a
        # validated 2xx keeps the run-label entry pending until the first GET
        # confirms its UID (Astra R4 P1-1).
        uid = _validate_created_pod(created, namespace, name, run_label)
        ledger.note_create_response(namespace, name, run_label, uid)

    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        gcode, pod_obj = client.request(
            "GET", f"/api/v1/namespaces/{namespace}/pods/{name}", timeout_s=timeout_s
        )
        if gcode == 200:
            meta = pod_obj.get("metadata") if isinstance(pod_obj, dict) else None
            observed = meta.get("uid") if isinstance(meta, dict) else None
            if ledger.create_unconfirmed(namespace, name, run_label):
                with guard.defer():
                    if observed == uid:
                        ledger.confirm_created_pod(namespace, name, run_label, uid)
                    else:
                        # The first GET contradicts the create response: the
                        # claimed UID is untrusted and the entry stays
                        # unresolved (teardown fails; never "removed").
                        ledger.mark_create_contradicted(
                            namespace, name, run_label, uid,
                            observed if isinstance(observed, str) else None,
                        )
                        raise GateError(
                            f"test pod {namespace}/{name}: create response UID {uid!r} "
                            f"contradicted by first GET UID {observed!r}"
                        )
            expect_eq(
                observed,
                uid,
                f"test pod {namespace}/{name} UID changed while waiting",
            )
            phase = pod_obj.get("status", {}).get("phase")
            if phase == "Running":
                return {"namespace": namespace, "name": name, "uid": uid, "run_label": run_label}
            if phase in ("Failed", "Succeeded"):
                raise GateError(f"test pod {namespace}/{name} entered terminal phase {phase}")
        time.sleep(poll_s)
    raise GateError(f"timed out waiting for test pod {namespace}/{name} Running")


def is_pod_deletion_proven(code: int, doc: Any, uid: str, name: str, namespace: str) -> bool:
    """Proof that pod `namespace/name` with `uid` is gone (Astra R3 P1-8):

      - HTTP 404 carrying a REAL object-level Kubernetes failure `Status`
        (`kind=Status`, EXPLICIT `status=Failure`, `reason=NotFound`,
        `code=404`; Astra R4 P1-3) whose `details`
        identify EXACTLY this pod (`details.kind` in `pods`/`pod`,
        `details.name == name`, core group). A route-level 404
        (`route_not_found()`: no `details`) or a NotFound for another
        object/kind is NOT proof;
      - HTTP 200 for a REPLACEMENT pod: `kind=Pod`, exact `metadata.namespace`
        and `metadata.name`, and a different non-empty `str` `metadata.uid`.

    Anything else (proxy/empty 404, 403/500/other Status, a foreign object,
    missing or identical UID) is NOT proof."""
    if not isinstance(doc, dict):
        return False
    if code == 404:
        details = doc.get("details")
        if not isinstance(details, dict):
            return False
        return (
            _is_failure_status(404, doc)  # explicit status=Failure (R4 P1-3)
            and doc.get("reason") == "NotFound"
            and details.get("kind") in ("pods", "pod")
            and details.get("name") == name
            and details.get("group", "") in ("", None)
        )
    if code == 200 and doc.get("kind") == "Pod":
        meta = doc.get("metadata")
        if not isinstance(meta, dict):
            return False
        other = meta.get("uid")
        return (
            meta.get("namespace") == namespace
            and meta.get("name") == name
            and isinstance(other, str)
            and bool(other.strip())
            and other != uid
        )
    return False


def _check_list_item_kind(item: dict[str, Any], context: str, idx: int) -> None:
    """A `PodList` item that EXPLICITLY declares another `kind` (or a
    non-core `apiVersion`) is a foreign resource: fail the whole list before
    any UID is adopted from it (Astra R4 P1-2). Omitted fields are allowed
    (the apiserver omits per-item `kind`/`apiVersion` in lists)."""
    if "kind" in item:
        expect(
            item["kind"] == "Pod",
            f"{context}: items[{idx}] kind {item['kind']!r} is not 'Pod' (foreign resource)",
        )
    if "apiVersion" in item:
        expect(
            item["apiVersion"] == "v1",
            f"{context}: items[{idx}] apiVersion {item['apiVersion']!r} is not 'v1' (foreign resource)",
        )


def _validate_pod_list(code: int, doc: Any, context: str) -> list[dict[str, Any]]:
    """Strict, COMPLETE `PodList` response (Astra R3 P1-7): HTTP 200,
    `kind == "PodList"`, list `metadata` (if present) an object with an EMPTY
    `continue` token and no positive `remainingItemCount` (a paginated /
    truncated list is never evidence of absence), and `items` a list whose
    every element is a pod object with `metadata` carrying non-empty `str`
    `name`, `namespace`, and `uid`, and no item may declare a `kind` other
    than `Pod` / an `apiVersion` other than `v1` (Astra R4 P1-2). Any
    malformed or foreign item fails closed."""
    expect(code == 200, f"{context}: HTTP {code}")
    expect(isinstance(doc, dict), f"{context}: response is not a JSON object")
    expect(doc.get("kind") == "PodList", f"{context}: kind {doc.get('kind')!r} is not 'PodList'")
    lmeta = doc.get("metadata", {})
    expect(isinstance(lmeta, dict), f"{context}: list metadata is not an object")
    cont = lmeta.get("continue", "")
    expect(
        cont is None or (isinstance(cont, str) and cont == ""),
        f"{context}: incomplete (paginated) list: metadata.continue={cont!r}",
    )
    remaining = lmeta.get("remainingItemCount")
    expect(
        remaining is None or (type(remaining) is int and remaining == 0),
        f"{context}: incomplete list: metadata.remainingItemCount={remaining!r}",
    )
    items = doc.get("items")
    expect(isinstance(items, list), f"{context}: 'items' is not a list ({type(items).__name__})")
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        expect(
            isinstance(item, dict) and isinstance(item.get("metadata"), dict),
            f"{context}: items[{idx}] is not a pod object with metadata",
        )
        _check_list_item_kind(item, context, idx)
        meta = item["metadata"]
        for key in ("name", "namespace", "uid"):
            val = meta.get(key)
            expect(
                isinstance(val, str) and bool(val.strip()),
                f"{context}: items[{idx}] malformed: metadata.{key}={val!r}",
            )
        out.append(item)
    return out


def _pending_pod_matches(meta: dict[str, Any], namespace: str, name: str, run_label: str) -> bool:
    """A listed pod is OUR pending create iff it is the exact recorded
    `(namespace, name)` AND carries both the gate and the per-run label."""
    labels = meta.get("labels")
    if not isinstance(labels, dict):
        return False
    return (
        meta.get("namespace") == namespace
        and meta.get("name") == name
        and labels.get(GATE_RUN_LABEL) == run_label
        and labels.get(GATE_LABEL) == GATE_ID
    )


POD_ABSENCE_MIN_CHECKS = 2


def _pending_absence_settled(consecutive_absent: int, elapsed_s: float, settle_s: float) -> bool:
    """Absence of a pending create is established only after the WHOLE
    settling window (measured from the start of TEARDOWN reconciliation, never
    from the POST) elapsed AND >= `POD_ABSENCE_MIN_CHECKS` consecutive valid
    `PodList` reads showed no match: every read inside the window is a chance
    to catch (and later delete) a late-materializing pod."""
    return consecutive_absent >= POD_ABSENCE_MIN_CHECKS and elapsed_s >= settle_s


def _pending_settle_origin(ledger: CleanupLedger, entry: tuple[str, str, str], reconcile_start: float) -> float:
    """The settling clock starts when teardown begins reconciling `entry`
    (Astra R3 P1-6), never at the POST."""
    del ledger, entry
    return reconcile_start


def teardown_gate_test_pods(
    client: Any,
    ledger: CleanupLedger,
    *,
    timeout_s: float,
    verify_timeout_s: float = 15.0,
    poll_s: float = 0.3,
    settle_s: float = 5.0,
) -> tuple[list[str], list[str]]:
    """Resolve pending (possibly ambiguous) creates, then delete every owned
    pod with a UID precondition and require proof of deletion.

    A pending create is re-listed (strictly valid, complete `PodList`)
    throughout a settling window that starts at teardown. It is resolved only
    by (a) a listing containing the exact recorded `(namespace, name)` with
    both labels (UID adopted, pod deleted below), or (b) settled absence when
    the POST had a DEFINITIVE server-side outcome (`not-sent` / definitive
    failure `Status`). Settled absence after an AMBIGUOUS POST (transport
    error, no/garbled/mismatched response, 5xx) is never certified as clean:
    the entry stays in `ledger.pending_pods` (reported as `unresolved_pods`)
    with an error, failing teardown. Returns `(removed_pods, errors)`."""
    removed: list[str] = []
    errors: list[str] = []

    for entry in list(ledger.pending_pods):
        p_ns, p_name, run_label = entry
        selector = f"{GATE_RUN_LABEL}={run_label}"
        list_path = f"/api/v1/namespaces/{p_ns}/pods?labelSelector={quote(selector, safe='')}"
        ctx = f"reconcile list for {p_ns}/{p_name} (run label {run_label})"
        since = _pending_settle_origin(ledger, entry, time.monotonic())
        deadline = max(time.monotonic(), since + settle_s) + verify_timeout_s
        consecutive_absent = 0
        last = "no response"
        resolved = False
        ambiguous_absent = False
        contradiction: tuple[str | None, str] | None = None
        while True:
            try:
                lcode, ldoc = client.request("GET", list_path, timeout_s=timeout_s)
                items = _validate_pod_list(lcode, ldoc, ctx)
                hits = [
                    it["metadata"]
                    for it in items
                    if _pending_pod_matches(it["metadata"], p_ns, p_name, run_label)
                ]
                expect(len(hits) <= 1, f"{ctx}: {len(hits)} pods match one (namespace, name)")
                if hits:
                    uid = hits[0].get("uid")
                    expect(
                        isinstance(uid, str) and bool(uid.strip()),
                        f"{ctx}: matching pod lacks metadata.uid",
                    )
                    claimed = ledger.pending_create_uid.get(entry)
                    if (
                        ledger.pending_outcome.get(entry) == POST_OUTCOME_CONTRADICTED
                        or (claimed is not None and claimed != uid)
                    ):
                        # The create response is contradicted (Astra R4 P1-1):
                        # delete the REAL pod by its observed UID, but keep the
                        # run-label entry unresolved and fail teardown.
                        ledger.mark_create_contradicted(p_ns, p_name, run_label, claimed, str(uid))
                        ledger.record_pod(p_ns, p_name, str(uid))
                        contradiction = (claimed, str(uid))
                        break
                    ledger.record_pod(p_ns, p_name, str(uid))
                    ledger.retire_pending_pod(p_ns, p_name, run_label)
                    resolved = True
                    break
                consecutive_absent += 1
                last = f"absent x{consecutive_absent}"
                if _pending_absence_settled(
                    consecutive_absent, time.monotonic() - since, settle_s
                ):
                    if ledger.post_outcome_definitive(entry):
                        ledger.retire_pending_pod(p_ns, p_name, run_label)
                        resolved = True
                    else:
                        ambiguous_absent = True
                    break
            except BaseException as exc:
                consecutive_absent = 0
                last = f"error: {exc}"
            if time.monotonic() >= deadline:
                break
            time.sleep(poll_s)
        if contradiction is not None:
            errors.append(
                f"unresolved_pods: pending create {p_ns}/{p_name} (run label {run_label}): "
                f"create response UID {contradiction[0]!r} contradicted by observed UID "
                f"{contradiction[1]!r}; the observed pod is deleted by its own UID but the "
                "create stays unresolved"
            )
        elif ambiguous_absent:
            errors.append(
                f"unresolved_pods: pending create {p_ns}/{p_name} (run label {run_label}) "
                f"absent after the settling window, but its POST never returned a definitive "
                f"server-side outcome ({ledger.pending_outcome.get(entry, POST_OUTCOME_AMBIGUOUS)}); "
                "refusing to certify clean absence"
            )
        elif not resolved:
            errors.append(
                f"unresolved_pods: pending create {p_ns}/{p_name} (run label {run_label}) "
                f"could not be resolved; absence not safely established (last {last})"
            )

    for p_ns, p_name, p_uid in list(ledger.pods):
        try:
            dcode, _ = client.request(
                "DELETE",
                f"/api/v1/namespaces/{p_ns}/pods/{p_name}",
                {"gracePeriodSeconds": 0, "preconditions": {"uid": p_uid}},
                timeout_s=timeout_s,
            )
        except BaseException as exc:
            errors.append(f"DELETE pod {p_ns}/{p_name} (uid={p_uid}) failed: {exc}")
            dcode = -1
        if dcode not in (-1, 200, 202, 404, 409):
            errors.append(f"DELETE pod {p_ns}/{p_name} (uid={p_uid}) returned HTTP {dcode}")
        last = "no response"
        gone = False
        # While a run-label entry for this (namespace, name) is unresolved, the
        # recorded UID is not confirmed: a "replacement" pod (different UID) may
        # be OUR pod, so only an object-level NotFound proves deletion.
        unconfirmed = any((e[0], e[1]) == (p_ns, p_name) for e in ledger.pending_pods)
        dl = time.monotonic() + verify_timeout_s
        while True:
            try:
                gc, gdoc = client.request(
                    "GET", f"/api/v1/namespaces/{p_ns}/pods/{p_name}", timeout_s=timeout_s
                )
                last = f"HTTP {gc}"
                if unconfirmed and gc != 404:
                    last = f"HTTP {gc} (create unconfirmed: only NotFound is proof)"
                elif is_pod_deletion_proven(gc, gdoc, p_uid, p_name, p_ns):
                    gone = True
                    break
            except BaseException as exc:
                last = f"error: {exc}"
            if time.monotonic() >= dl:
                break
            time.sleep(poll_s)
        if gone:
            removed.append(f"{p_ns}/{p_name}:{p_uid}")
        else:
            errors.append(
                f"pod {p_ns}/{p_name} (uid={p_uid}) deletion not proven after DELETE "
                f"(last GET {last}; require a NotFound Status (404) or a different non-empty uid)"
            )
    return removed, errors



# ---------------------------------------------------------------------------
# Live Release-Gate Runner
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class LiveConfig:
    runtime_endpoint: str | None
    cri_handler_spec: str | None
    native_runtime_socket: str | None
    crictl_bin: str | None
    crictl_sha256: str | None
    allow_system_crictl: bool
    strict_release_gate: bool
    rustkube_ctl_bin: str | None
    server_single_bin: str | None
    kubelet_bin: str | None
    pod_name: str | None
    pod_namespace: str
    pod_uid: str | None
    container_name: str
    kubelet_container_id: str | None
    native_pod_name: str | None
    native_pod_namespace: str
    native_pod_uid: str | None
    native_container_name: str
    expected_log_lines: list[str]
    tail_n: int
    baseline_sandbox_ids: set[str]
    baseline_container_ids: set[str]
    cleanup_target_cri: bool
    kubeconfig: str | None
    runtime_class: str | None
    test_image: str
    doc_source_paths: list[Path]
    report_json: str | None
    work_dir: str | None
    timeout_s: float
    env_override: dict[str, str] | None = None
    is_self_test: bool = False
    # Teardown tuning / hermetic test hooks (live CLI keeps the defaults).
    teardown_grace_s: float = 3.0
    kill_wait_s: float = 2.0
    pgid_liveness_probe: Any = None
    # Report-publication syscall seam (`ReportIO`) for hermetic fault injection.
    report_io: Any = None
    # Settling window for ambiguous pod creates (None -> min(timeout_s, 15s)).
    pod_settle_s: float | None = None


# Every probe that must PASS for `counts_for_gate=true`. In strict mode a
# missing/skipped entry is a FAIL (non-zero exit), never a silent SKIP.
REQUIRED_GATE_CHECKS: tuple[str, ...] = (
    "policy_and_delegated_endpoint",
    "crictl_binary_pin_and_stage",
    "native_no_cri_facade",
    "crictl_version",
    "crictl_pods",
    "crictl_ps",
    "crictl_logs",
    "crictl_exec",
    "crictl_images",
    "crictl_inspect",
    "crictl_stats",
    "rustkube_ctl_native_inspection",
    "rustkube_ctl_native_logs_exec",
    "deterministic_cleanup",
)


def _probe_binary_metadata(
    bin_path: str, label: str, registry: ProcessRegistry, timeout_s: float
) -> dict[str, Any]:
    """Verify an optional RustKube binary (`--server-single-bin` / `--kubelet-bin`)
    exists as a regular executable and record its `--help` / `--version`."""
    real = os.path.realpath(bin_path)
    st = os.stat(real)
    expect(stat.S_ISREG(st.st_mode), f"{label} {bin_path!r} is not a regular file")
    expect(bool(st.st_mode & 0o111), f"{label} {bin_path!r} is not executable")
    ver = registry.run([real, "--version"], timeout_s=timeout_s)
    hlp = registry.run([real, "--help"], timeout_s=timeout_s)
    expect_eq(hlp.returncode, 0, f"{label} --help failed (rc={hlp.returncode})")
    return {
        "path": real,
        "version_rc": ver.returncode,
        "version": ver.stdout.strip().splitlines()[0] if ver.stdout.strip() else "",
        "help_bytes": len(hlp.stdout.encode("utf-8")),
    }


def _baseline_cri_ids(
    crictl_bin: str,
    runtime_endpoint: str,
    registry: ProcessRegistry,
    *,
    config_path: str,
    env: dict[str, str] | None,
    timeout_s: float,
) -> tuple[set[str], set[str]]:
    """Snapshot pre-existing sandbox & container IDs before creating a test pod."""
    pods_res = registry.run(
        _crictl_argv(crictl_bin, config_path, runtime_endpoint, "pods", "-o", "json"),
        env=env,
        timeout_s=timeout_s,
    )
    expect_eq(pods_res.returncode, 0, f"baseline crictl pods failed: {pods_res.stderr!r}")
    pdoc = parse_strict_json_object(pods_res.stdout, "baseline crictl pods")
    sb_ids = {
        str(it["id"])
        for it in _extract_nullable_list(pdoc, "items", "baseline crictl pods")
        if isinstance(it, dict) and isinstance(it.get("id"), str)
    }

    ps_res = registry.run(
        _crictl_argv(crictl_bin, config_path, runtime_endpoint, "ps", "-a", "-o", "json"),
        env=env,
        timeout_s=timeout_s,
    )
    expect_eq(ps_res.returncode, 0, f"baseline crictl ps failed: {ps_res.stderr!r}")
    cdoc = parse_strict_json_object(ps_res.stdout, "baseline crictl ps")
    c_ids = {
        str(c["id"])
        for c in _extract_nullable_list(cdoc, "containers", "baseline crictl ps")
        if isinstance(c, dict) and isinstance(c.get("id"), str)
    }
    return sb_ids, c_ids


def _incomplete_report(cfg: LiveConfig, started_at: str) -> dict[str, Any]:
    """Placeholder published before any probe runs, so a stale prior `PASS`
    report can never survive a crashed/killed run."""
    return {
        "schema_version": SCHEMA_VERSION,
        "gate": GATE_ID,
        "mode": "self-test-live" if cfg.is_self_test else "live",
        "strict_release_gate": cfg.strict_release_gate,
        "verdict": "INCOMPLETE",
        "counts_for_gate": False,
        "gate_ineligible_reasons": ["run-incomplete"],
        "fatal_error": None,
        "started_at": started_at,
        "finished_at": None,
        "checks": [],
    }


def _absorb_post_commit_signals() -> None:
    """From the final commit through process exit, SIGINT/SIGTERM are IGNORED
    (`SIG_IGN`) so the exit status always matches the committed report
    (Astra R4 P1-7). Only the CLI uses this; it never returns to a caller
    that expects default signal dispositions."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)


def run_live(
    cfg: LiveConfig, *, restore_signal_handlers: bool = True
) -> tuple[int, dict[str, Any]]:
    """Execute the `test-crictl` release gate and return `(exit_code, report)`.

    Exit codes: `0` PASS, `1` FAIL, `128+signum` (`130` SIGINT / `143` SIGTERM)
    INTERRUPTED. Teardown and report publication run with signals deferred
    WITHOUT re-raising, so a signal during cleanup is recorded, the final
    `INTERRUPTED` report atomically replaces any earlier report, and the
    function still returns normally.

    `restore_signal_handlers=True` (library / unit-test callers) restores the
    previous SIGINT/SIGTERM handlers on return. The CLI passes `False`: the
    post-commit absorption stays in effect (`SIG_IGN`, installed BEFORE the
    deferral ends) until the process exits, so a signal after the commit can
    never turn a committed PASS into a signal death (Astra R4 P1-7)."""
    started_at = utc_now_iso()
    t_start = time.monotonic()
    guard = SignalGuard()
    guard.install()
    registry = ProcessRegistry(
        guard, liveness=cfg.pgid_liveness_probe, kill_wait_s=cfg.kill_wait_s
    )
    ledger = CleanupLedger()

    checks: list[dict[str, Any]] = []
    gate_ineligible_reasons: list[str] = []
    crictl_meta: dict[str, Any] = {
        "source_path": None,
        "staged_path": None,
        "sha256": None,
        "sha256_verified": False,
        "allow_system_crictl": cfg.allow_system_crictl,
        "runtime_endpoint": cfg.runtime_endpoint,
        "version": None,
    }
    binaries_meta: dict[str, Any] = {}
    cleanup_report: dict[str, Any] = {
        "attempted": False,
        "ok": True,
        "removed_containers": [],
        "removed_sandboxes": [],
        "removed_pods": [],
        "stopped_pgids": [],
        "leaked_pgids": [],
        "preserved_workdir": None,
        "unresolved_pods": [],
        "errors": [],
    }

    workdir: PinnedWorkDir | None = None
    staged_crictl: StagedBinary | None = None
    crictl_config: str | None = None
    kube_client: MinimalKubeClient | None = None
    fatal_error: str | None = None
    body_exc: BaseException | None = None
    shielded = False

    def record_check(name: str, fn: Any) -> Any:
        c_t0 = time.monotonic()
        try:
            res = fn()
            checks.append(
                {
                    "name": name,
                    "status": "PASS",
                    "detail": res if isinstance(res, (dict, str, int, float, bool)) else "ok",
                    "duration_s": round(time.monotonic() - c_t0, 4),
                }
            )
            return res
        except Interrupted:
            checks.append(
                {
                    "name": name,
                    "status": "FAIL",
                    "detail": "cancelled by signal",
                    "duration_s": round(time.monotonic() - c_t0, 4),
                }
            )
            raise
        except BaseException as exc:
            checks.append(
                {
                    "name": name,
                    "status": "FAIL",
                    "detail": str(exc),
                    "duration_s": round(time.monotonic() - c_t0, 4),
                }
            )
            raise

    def skip_required(name: str, reason_code: str, detail: str) -> None:
        """A required probe could not run: FAIL in strict mode, SKIP otherwise."""
        gate_ineligible_reasons.append(reason_code)
        if cfg.strict_release_gate:
            checks.append(
                {
                    "name": name,
                    "status": "FAIL",
                    "detail": f"required probe skipped in strict release-gate mode: {detail}",
                    "duration_s": 0.0,
                }
            )
        else:
            checks.append({"name": name, "status": "SKIP", "detail": detail, "duration_s": 0.0})

    try:
        try:
            if cfg.report_json:
                # Invalidate any earlier report (e.g. a stale PASS) up front.
                write_report_atomic(
                    Path(cfg.report_json), _incomplete_report(cfg, started_at), io=cfg.report_io
                )

            workdir = PinnedWorkDir(base_dir=cfg.work_dir, prefix="rkc-")
            registry.pre_spawn_check = workdir.verify_pinned
            cri_stage_dir = workdir.make_subdir("cri-bin")
            ctl_stage_dir = workdir.make_subdir("ctl-bin")

            # 1. Strict release-gate policy + delegated CRI endpoint refusal check.
            def check_policy_and_endpoint() -> dict[str, Any]:
                if cfg.allow_system_crictl:
                    if cfg.strict_release_gate:
                        raise GateError(
                            "--allow-system-crictl is rejected in strict release-gate mode; "
                            "provide --crictl-bin with pinned --crictl-sha256"
                        )
                    gate_ineligible_reasons.append("allow-system-crictl-unpinned")

                expect(
                    bool(cfg.runtime_endpoint),
                    "refusing to run against native-only runtime: delegated "
                    "--runtime-endpoint unix:///... (`cri:<socket>`) is required "
                    "(the native rustkube-rt runtime has no CRI server facade by design)",
                )
                socket_path = parse_runtime_endpoint_url(cfg.runtime_endpoint or "")

                expected_remote_handler: str | None = None
                if cfg.cri_handler_spec:
                    hs = parse_handler_spec(cfg.cri_handler_spec)
                    expect_eq(
                        hs.endpoint.socket_path,
                        socket_path,
                        f"--cri-handler-spec socket {hs.endpoint.socket_path!r} disagrees with "
                        f"--runtime-endpoint {cfg.runtime_endpoint!r}",
                    )
                    if hs.endpoint.remote_handler:
                        expected_remote_handler = hs.endpoint.remote_handler

                if cfg.native_runtime_socket:
                    native_canon = os.path.realpath(cfg.native_runtime_socket)
                    expect(
                        socket_path != native_canon and socket_path != cfg.native_runtime_socket,
                        f"refusing delegated check: --runtime-endpoint {cfg.runtime_endpoint!r} "
                        f"points to native runtime socket {cfg.native_runtime_socket!r}",
                    )

                sock_kind = verify_unix_socket_fs(
                    socket_path, require_stream=True, label="delegated CRI socket"
                )
                return {
                    "socket_path": socket_path,
                    "socket_type": sock_kind,
                    "expected_remote_handler": expected_remote_handler,
                }

            ep_info = record_check("policy_and_delegated_endpoint", check_policy_and_endpoint)

            # 2. Stage & SHA-256-verify `crictl` binary (zero TOCTOU, FD-anchored).
            def check_stage_crictl() -> dict[str, Any]:
                nonlocal staged_crictl, crictl_config
                src = cfg.crictl_bin
                if not src:
                    if cfg.allow_system_crictl and not cfg.strict_release_gate:
                        src = shutil.which("crictl")
                        expect(
                            bool(src),
                            "--allow-system-crictl requested but `crictl` not found in PATH",
                        )
                    else:
                        raise GateError(
                            "missing --crictl-bin (and --allow-system-crictl is disallowed in strict mode)"
                        )
                staged = stage_verified_binary(
                    src or "",
                    cri_stage_dir,
                    "crictl",
                    expected_sha256=cfg.crictl_sha256,
                    pinned_table=PINNED_CRICTL_SHA256,
                    allow_unpinned=cfg.allow_system_crictl and not cfg.strict_release_gate,
                    dst_dir_fd=workdir.subdir_fd("cri-bin") if workdir is not None else None,
                )
                if workdir is not None and staged.exec_handle is not None:
                    workdir.hold(staged.exec_handle)
                    registry.register_exec(staged.exec_handle)
                staged_crictl = staged
                crictl_meta["source_path"] = staged.source_path
                crictl_meta["staged_path"] = staged.staged_path
                crictl_meta["sha256"] = staged.sha256
                crictl_meta["sha256_verified"] = staged.sha256_verified
                crictl_meta["pin_source"] = staged.pin_source
                if not staged.sha256_verified:
                    gate_ineligible_reasons.append("crictl-sha256-unverified")
                # Harness-owned crictl config: never inherit host /etc/crictl.yaml.
                if workdir is None:
                    raise GateError("unreachable: workdir missing")
                crictl_config = write_crictl_config(
                    workdir, cfg.runtime_endpoint or "", cfg.timeout_s
                )
                crictl_meta["config_path"] = crictl_config
                return {
                    "sha256": staged.sha256,
                    "sha256_verified": staged.sha256_verified,
                    "pin_source": staged.pin_source,
                    "exec_by_fd": staged.exec_handle is not None,
                    "config_path": crictl_config,
                }

            record_check("crictl_binary_pin_and_stage", check_stage_crictl)
            if staged_crictl is None or crictl_config is None:
                raise GateError("unreachable: crictl binary/config not staged")
            crictl_exec = staged_crictl.staged_path
            runtime_ep = cfg.runtime_endpoint or ""
            env = cfg.env_override

            def crictl(*args: str) -> CmdResult:
                return registry.run(
                    _crictl_argv(crictl_exec, crictl_config, runtime_ep, *args),
                    env=env,
                    timeout_s=cfg.timeout_s,
                )

            # Optional binary metadata verification for `--server-single-bin` / `--kubelet-bin`.
            if cfg.server_single_bin:
                binaries_meta["server_single"] = record_check(
                    "server_single_bin_probe",
                    lambda: _probe_binary_metadata(
                        cfg.server_single_bin or "",
                        "--server-single-bin",
                        registry,
                        cfg.timeout_s,
                    ),
                )
            if cfg.kubelet_bin:
                binaries_meta["kubelet"] = record_check(
                    "kubelet_bin_probe",
                    lambda: _probe_binary_metadata(
                        cfg.kubelet_bin or "",
                        "--kubelet-bin",
                        registry,
                        cfg.timeout_s,
                    ),
                )

            # 3. Explicit negative check: native `rustkube-rt` exposes NO CRI server facade.
            if cfg.native_runtime_socket:
                record_check(
                    "native_no_cri_facade",
                    lambda: validate_native_no_cri_facade(
                        crictl_exec,
                        cfg.native_runtime_socket or "",
                        registry,
                        config_path=crictl_config or "",
                        env=env,
                        timeout_s=cfg.timeout_s,
                    ),
                )
            else:
                skip_required(
                    "native_no_cri_facade",
                    "native-no-cri-facade-not-exercised",
                    "--native-runtime-socket not provided",
                )

            # 4. `crictl version` check (strict CRI v1).
            def check_version() -> dict[str, str]:
                res = crictl("version")
                expect_eq(
                    res.returncode,
                    0,
                    f"crictl version failed (rc={res.returncode}, stderr={res.stderr!r})",
                )
                parsed = parse_crictl_version(res.stdout)
                crictl_meta["version"] = parsed
                return parsed

            record_check("crictl_version", check_version)

            # 5. Prepare target pod identity (either via live Kubernetes API create or explicit UID).
            baseline_sbs = set(cfg.baseline_sandbox_ids)
            baseline_cs = set(cfg.baseline_container_ids)
            pod_name = cfg.pod_name
            pod_ns = cfg.pod_namespace
            pod_uid = cfg.pod_uid

            if cfg.kubeconfig:
                kube_client = MinimalKubeClient(Path(cfg.kubeconfig), workdir)
                b_sb, b_c = _baseline_cri_ids(
                    crictl_exec,
                    runtime_ep,
                    registry,
                    config_path=crictl_config or "",
                    env=env,
                    timeout_s=cfg.timeout_s,
                )
                baseline_sbs.update(b_sb)
                baseline_cs.update(b_c)

                run_label = secrets.token_hex(8)
                pod_name = pod_name or f"rk-crictl-gate-{run_label}"
                log_script = "; sleep 0.2; ".join(
                    f"printf '%s\\n' '{ln}'{(' >&2' if 'stderr' in ln else '')}"
                    for ln in cfg.expected_log_lines
                )
                pod_spec: dict[str, Any] = {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": pod_name,
                        "namespace": pod_ns,
                        "labels": {GATE_LABEL: GATE_ID, GATE_RUN_LABEL: run_label},
                    },
                    "spec": {
                        "restartPolicy": "Never",
                        "containers": [
                            {
                                "name": cfg.container_name,
                                "image": cfg.test_image,
                                "command": ["sh", "-c", f"{log_script}; exec sleep 300"],
                            }
                        ],
                    },
                }
                if cfg.runtime_class:
                    pod_spec["spec"]["runtimeClassName"] = cfg.runtime_class

                def create_api_pod() -> dict[str, Any]:
                    nonlocal pod_uid
                    if kube_client is None:
                        raise GateError("kube client missing")
                    res = create_gate_test_pod(
                        kube_client,
                        ledger,
                        guard,
                        namespace=pod_ns,
                        name=pod_name or "",
                        run_label=run_label,
                        pod_spec=pod_spec,
                        timeout_s=cfg.timeout_s,
                    )
                    pod_uid = str(res["uid"])
                    if len(cfg.expected_log_lines) > 1:
                        time.sleep(0.25 * len(cfg.expected_log_lines) + 0.5)
                    return res

                record_check("create_delegated_test_pod", create_api_pod)

            expect(
                bool(pod_name) and bool(pod_uid),
                "target pod identity (--pod-name and --pod-uid, or --kubeconfig) is required; "
                "refusing to guess or match arbitrary pre-existing pods",
            )
            target = ExpectedPod(
                name=pod_name or "",
                namespace=pod_ns,
                uid=pod_uid or "",
                container_name=cfg.container_name,
                kubelet_container_id=cfg.kubelet_container_id,
                expected_runtime_handler=ep_info.get("expected_remote_handler"),
            )

            # 6. `crictl pods -o json` check.
            def check_pods() -> dict[str, Any]:
                res = crictl("pods", "-o", "json")
                expect_eq(
                    res.returncode,
                    0,
                    f"crictl pods -o json failed (rc={res.returncode}, stderr={res.stderr!r})",
                )
                sb = validate_crictl_pods_json(
                    res.stdout, target, baseline_sandbox_ids=baseline_sbs
                )
                if cfg.cleanup_target_cri:
                    ledger.record_sandbox(str(sb["id"]))
                return {
                    "sandbox_id": sb["id"],
                    "state": sb["state"],
                    "pod_uid": target.uid,
                }

            sb_info = record_check("crictl_pods", check_pods)
            sandbox_id = str(sb_info["sandbox_id"])

            # 7. `crictl ps -a -o json` + pod-scoped `crictl ps --pod <id> -a -o json`.
            target_container: dict[str, Any] = {}

            def check_ps() -> dict[str, Any]:
                res = crictl("ps", "-a", "-o", "json")
                expect_eq(
                    res.returncode,
                    0,
                    f"crictl ps -a -o json failed (rc={res.returncode}, stderr={res.stderr!r})",
                )
                c = validate_crictl_ps_json(
                    res.stdout,
                    target,
                    sandbox_id,
                    baseline_container_ids=baseline_cs,
                    pod_scoped=False,
                )
                cid = str(c["id"])
                if cfg.cleanup_target_cri:
                    ledger.record_container(cid)
                target_container.update(c)

                # Cross-check pod-filtered listing does not leak foreign sandbox containers.
                scoped_res = crictl("ps", "--pod", sandbox_id, "-a", "-o", "json")
                expect_eq(
                    scoped_res.returncode,
                    0,
                    f"crictl ps --pod {sandbox_id} -a -o json failed (rc={scoped_res.returncode})",
                )
                c_scoped = validate_crictl_ps_json(
                    scoped_res.stdout,
                    target,
                    sandbox_id,
                    baseline_container_ids=baseline_cs,
                    pod_scoped=True,
                )
                expect_eq(
                    c_scoped["id"],
                    cid,
                    "crictl ps --pod returned a different container ID than ps -a",
                )
                return {
                    "container_id": cid,
                    "sandbox_id": sandbox_id,
                    "state": c["state"],
                    "kubelet_container_id": c["labels"][LABEL_CONTAINER_ID],
                }

            c_info = record_check("crictl_ps", check_ps)
            container_id = str(c_info["container_id"])

            # 8. `crictl logs` (full, --tail, -t, --tail -t, plus negative nonexistent container).
            def check_logs() -> dict[str, Any]:
                full_res = crictl("logs", container_id)
                expect_eq(
                    full_res.returncode,
                    0,
                    f"crictl logs failed (rc={full_res.returncode}, stderr={full_res.stderr!r})",
                )
                tail_res = crictl("logs", "--tail", str(cfg.tail_n), container_id)
                expect_eq(
                    tail_res.returncode,
                    0,
                    f"crictl logs --tail failed (rc={tail_res.returncode}, stderr={tail_res.stderr!r})",
                )
                ts_res = crictl("logs", "-t", container_id)
                expect_eq(
                    ts_res.returncode,
                    0,
                    f"crictl logs -t failed (rc={ts_res.returncode}, stderr={ts_res.stderr!r})",
                )
                tail_ts_res = crictl("logs", "--tail", str(cfg.tail_n), "-t", container_id)
                expect_eq(
                    tail_ts_res.returncode,
                    0,
                    f"crictl logs --tail -t failed (rc={tail_ts_res.returncode})",
                )
                bogus_logs = crictl("logs", "nonexistent-container-id-0000")
                expect_clean_failure(
                    bogus_logs.returncode,
                    "crictl logs (nonexistent container)",
                    bogus_logs.stdout,
                    bogus_logs.stderr,
                )
                return validate_logs_output(
                    full_stdout=full_res.stdout,
                    full_stderr=full_res.stderr,
                    tail_stdout=tail_res.stdout,
                    tail_stderr=tail_res.stderr,
                    ts_stdout=ts_res.stdout,
                    ts_stderr=ts_res.stderr,
                    tail_ts_stdout=tail_ts_res.stdout,
                    tail_ts_stderr=tail_ts_res.stderr,
                    expected_lines=cfg.expected_log_lines,
                    tail_n=cfg.tail_n,
                    label="crictl logs",
                )

            record_check("crictl_logs", check_logs)

            # 9. `crictl exec` (exit 0 + remote non-zero status + stdout/stderr separation).
            def check_exec() -> dict[str, Any]:
                ok_cmd = (
                    f"printf '%s\\n' '{DEFAULT_EXEC_OUT_MARKER}'; "
                    f"printf '%s\\n' '{DEFAULT_EXEC_ERR_MARKER}' >&2"
                )
                fail_cmd = (
                    f"printf '%s\\n' '{DEFAULT_EXEC_FAIL_OUT}'; "
                    f"printf '%s\\n' '{DEFAULT_EXEC_FAIL_ERR}' >&2; "
                    f"exit {DEFAULT_EXEC_FAIL_CODE}"
                )
                ok_res = crictl("exec", container_id, "sh", "-c", ok_cmd)
                fail_res = crictl("exec", container_id, "sh", "-c", fail_cmd)
                bogus_res = crictl("exec", "nonexistent-container-id-0000", "true")
                return validate_exec_results(
                    ok_res=ok_res,
                    fail_res=fail_res,
                    bogus_res=bogus_res,
                    out_marker=DEFAULT_EXEC_OUT_MARKER,
                    err_marker=DEFAULT_EXEC_ERR_MARKER,
                    fail_out_marker=DEFAULT_EXEC_FAIL_OUT,
                    fail_err_marker=DEFAULT_EXEC_FAIL_ERR,
                    expected_fail_code=DEFAULT_EXEC_FAIL_CODE,
                    label="crictl exec",
                    allow_upstream_wrapped_exit=True,
                )

            record_check("crictl_exec", check_exec)

            # 10. `crictl images` (image service on the same delegated endpoint).
            def check_images() -> dict[str, Any]:
                res = registry.run(
                    _crictl_argv(
                        crictl_exec,
                        crictl_config,
                        runtime_ep,
                        "--image-endpoint",
                        runtime_ep,
                        "images",
                        "-o",
                        "json",
                    ),
                    env=env,
                    timeout_s=cfg.timeout_s,
                )
                expect_eq(
                    res.returncode,
                    0,
                    f"crictl images -o json failed (rc={res.returncode}, stderr={res.stderr!r})",
                )
                return validate_crictl_images_json(res.stdout, target_container)

            record_check("crictl_images", check_images)

            # 11. `crictl inspect` (status of the attributed container + bogus-ID rejection).
            def check_inspect() -> dict[str, Any]:
                res = crictl("inspect", "-o", "json", container_id)
                expect_eq(
                    res.returncode,
                    0,
                    f"crictl inspect -o json failed (rc={res.returncode}, stderr={res.stderr!r})",
                )
                out = validate_crictl_inspect_json(res.stdout, target, container_id, sandbox_id)
                bogus = crictl("inspect", "-o", "json", "nonexistent-container-id-0000")
                expect_clean_failure(
                    bogus.returncode,
                    "crictl inspect (nonexistent container)",
                    bogus.stdout,
                    bogus.stderr,
                )
                return out

            record_check("crictl_inspect", check_inspect)

            # 12. `crictl stats` (live CPU/memory sample for the attributed container).
            def check_stats() -> dict[str, Any]:
                res = crictl("stats", "-o", "json", "--id", container_id)
                expect_eq(
                    res.returncode,
                    0,
                    f"crictl stats -o json failed (rc={res.returncode}, stderr={res.stderr!r})",
                )
                return validate_crictl_stats_json(res.stdout, target, container_id)

            record_check("crictl_stats", check_stats)

            # 13. Native-runtime `rustkube ctl` inspection equivalent & CLI doc verification.
            native_target: ExpectedPod | None = None
            if cfg.native_pod_name and cfg.native_pod_uid:
                native_target = ExpectedPod(
                    name=cfg.native_pod_name,
                    namespace=cfg.native_pod_namespace,
                    uid=cfg.native_pod_uid,
                    container_name=cfg.native_container_name,
                )
            native_live_ready = bool(cfg.native_runtime_socket) and native_target is not None
            if cfg.rustkube_ctl_bin:

                def check_native_ctl() -> dict[str, Any]:
                    ctl_name = Path(cfg.rustkube_ctl_bin or "rustkube").name
                    staged_ctl = stage_verified_binary(
                        cfg.rustkube_ctl_bin or "",
                        ctl_stage_dir,
                        ctl_name,
                        expected_sha256=None,
                        pinned_table={},
                        allow_unpinned=True,
                        dst_dir_fd=workdir.subdir_fd("ctl-bin") if workdir is not None else None,
                    )
                    if workdir is not None and staged_ctl.exec_handle is not None:
                        workdir.hold(staged_ctl.exec_handle)
                        registry.register_exec(staged_ctl.exec_handle)
                    return validate_rustkube_ctl_native(
                        staged_ctl.staged_path,
                        registry,
                        native_socket_path=cfg.native_runtime_socket if native_live_ready else None,
                        native_target=native_target if native_live_ready else None,
                        expected_log_lines=cfg.expected_log_lines,
                        tail_n=cfg.tail_n,
                        doc_source_paths=cfg.doc_source_paths or None,
                        env=env,
                        timeout_s=cfg.timeout_s,
                    )

                native_res = record_check("rustkube_ctl_native_inspection", check_native_ctl)
                if native_live_ready:
                    live = native_res.get("live_native", {}) if isinstance(native_res, dict) else {}

                    def check_native_logs_exec() -> dict[str, Any]:
                        expect(
                            live.get("executed") is True
                            and live.get("logs_verified") is True
                            and live.get("exec_verified") is True
                            and bool(live.get("matched_container_id")),
                            f"native rustkube ctl logs/exec not verified: {live!r}",
                        )
                        return {
                            "matched_container_id": live["matched_container_id"],
                            "logs_verified": True,
                            "exec_verified": True,
                        }

                    record_check("rustkube_ctl_native_logs_exec", check_native_logs_exec)
                else:
                    missing = []
                    if not cfg.native_runtime_socket:
                        missing.append("--native-runtime-socket")
                    if native_target is None:
                        missing.append("--native-pod-name/--native-pod-uid")
                    skip_required(
                        "rustkube_ctl_native_logs_exec",
                        "native-ctl-logs-exec-not-exercised",
                        f"native rustkube ctl logs/exec not verified: missing {', '.join(missing)}",
                    )
            else:
                skip_required(
                    "rustkube_ctl_native_inspection",
                    "rustkube-ctl-native-inspection-not-exercised",
                    "--rustkube-ctl-bin not provided",
                )
                skip_required(
                    "rustkube_ctl_native_logs_exec",
                    "native-ctl-logs-exec-not-exercised",
                    "--rustkube-ctl-bin not provided",
                )
        except BaseException as exc:
            body_exc = exc

        # Shield teardown + report publication. Inline counter bump (no call, so
        # no eval-breaker point): a signal from here on is only RECORDED.
        guard._deferred += 1
        shielded = True

        if body_exc is not None:
            fatal_error = str(body_exc) or type(body_exc).__name__

        cleanup_report["attempted"] = True

        # Clean up Kubernetes API test pods (reconciling ambiguous creates by run label).
        if kube_client is not None and (ledger.pods or ledger.pending_pods):
            try:
                removed_pods, pod_errs = teardown_gate_test_pods(
                    kube_client,
                    ledger,
                    timeout_s=cfg.timeout_s,
                    verify_timeout_s=min(cfg.timeout_s, 15.0),
                    settle_s=(
                        cfg.pod_settle_s
                        if cfg.pod_settle_s is not None
                        else min(cfg.timeout_s, 15.0)
                    ),
                )
                cleanup_report["removed_pods"] = removed_pods
                cleanup_report["errors"].extend(pod_errs)
            except BaseException as exc:
                cleanup_report["errors"].append(f"pod teardown error: {exc}")
        elif ledger.pods or ledger.pending_pods:
            cleanup_report["errors"].append(
                f"owned API pods {ledger.pods + ledger.pending_pods} cannot be deleted (no API client)"
            )
        cleanup_report["unresolved_pods"] = [
            f"{ns}/{nm} (run label {rl})" for ns, nm, rl in ledger.pending_pods
        ]

        # Clean up any harness-owned CRI containers & sandboxes via staged crictl.
        if (
            staged_crictl is not None
            and crictl_config is not None
            and cfg.runtime_endpoint
            and (ledger.container_ids or ledger.sandbox_ids)
        ):
            try:
                cri_clean = cleanup_cri_ledger(
                    staged_crictl.staged_path,
                    cfg.runtime_endpoint,
                    ledger,
                    registry,
                    config_path=crictl_config,
                    env=cfg.env_override,
                    timeout_s=cfg.timeout_s,
                )
                cleanup_report["removed_containers"] = cri_clean["removed_containers"]
                cleanup_report["removed_sandboxes"] = cri_clean["removed_sandboxes"]
                cleanup_report["errors"].extend(cri_clean["errors"])
            except BaseException as exc:
                cleanup_report["errors"].append(f"CRI ledger cleanup error: {exc}")

        # Terminate any remaining owned subprocess groups (ownership retained on failure).
        pg_errs: list[str] = []
        try:
            pg_errs = registry.terminate_all(grace_s=cfg.teardown_grace_s)
        except BaseException as exc:
            pg_errs = [f"process-group teardown error: {exc}"]
        cleanup_report["stopped_pgids"] = list(registry.stopped_pgids)
        cleanup_report["leaked_pgids"] = registry.owned_pgids()
        cleanup_report["errors"].extend(pg_errs)

        # Never delete the workdir while any owned process group remains.
        if workdir is not None:
            owned_left = registry.owned_pgids()
            if pg_errs or owned_left:
                workdir.release()
                cleanup_report["preserved_workdir"] = str(workdir.path)
                cleanup_report["errors"].append(
                    f"preserving workdir {workdir.path} because owned process groups "
                    f"{owned_left} are still alive (teardown failed)"
                )
            else:
                try:
                    workdir.cleanup()
                except BaseException as exc:
                    workdir.release()
                    cleanup_report["preserved_workdir"] = str(workdir.path)
                    cleanup_report["errors"].append(f"workdir cleanup failed: {exc}")

        cleanup_report["ok"] = len(cleanup_report["errors"]) == 0
        if cleanup_report["ok"]:
            checks.append(
                {
                    "name": "deterministic_cleanup",
                    "status": "PASS",
                    "detail": "all harness-owned resources and PGIDs cleaned",
                    "duration_s": 0.0,
                }
            )
        else:
            checks.append(
                {
                    "name": "deterministic_cleanup",
                    "status": "FAIL",
                    "detail": "; ".join(cleanup_report["errors"]),
                    "duration_s": 0.0,
                }
            )

        def build_report(sig: int | None) -> tuple[int, dict[str, Any]]:
            reasons = list(gate_ineligible_reasons)
            passed_count = sum(1 for c in checks if c["status"] == "PASS")
            failed_count = sum(1 for c in checks if c["status"] == "FAIL")
            skipped_count = sum(1 for c in checks if c["status"] == "SKIP")
            passed_names = {c["name"] for c in checks if c["status"] == "PASS"}
            missing_required = [n for n in REQUIRED_GATE_CHECKS if n not in passed_names]
            cancelled = sig is not None or isinstance(body_exc, Interrupted)
            fatal = fatal_error
            if not cfg.strict_release_gate:
                reasons.append("non-strict-mode")
            if skipped_count > 0:
                reasons.append("required-checks-skipped")
            if missing_required:
                reasons.append("required-checks-not-passed")

            if cancelled:
                reasons.append("cancelled-by-signal")
                verdict = "INTERRUPTED"
                if fatal is None:
                    fatal = f"cancelled by signal {sig}"
                rc = exit_code_for_signal(sig if sig is not None else signal.SIGTERM)
            elif failed_count == 0 and fatal is None and not (
                cfg.strict_release_gate and (skipped_count > 0 or missing_required)
            ):
                verdict = "PASS"
                rc = 0
            else:
                verdict = "FAIL"
                rc = 1
                if fatal is None and cfg.strict_release_gate and missing_required:
                    fatal = f"strict mode: required probes not passed: {missing_required}"

            counts_for_gate = (
                verdict == "PASS"
                and cfg.strict_release_gate
                and len(reasons) == 0
                and skipped_count == 0
                and not missing_required
                and crictl_meta["sha256_verified"] is True
                and not cfg.allow_system_crictl
            )
            report: dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "gate": GATE_ID,
                "mode": "self-test-live" if cfg.is_self_test else "live",
                "strict_release_gate": cfg.strict_release_gate,
                "verdict": verdict,
                "exit_code": rc,
                "counts_for_gate": counts_for_gate,
                "gate_ineligible_reasons": sorted(set(reasons)),
                "required_checks_not_passed": missing_required,
                "cancelled_signal": sig,
                "fatal_error": fatal,
                "started_at": started_at,
                "finished_at": utc_now_iso(),
                "duration_s": round(time.monotonic() - t_start, 4),
                "crictl": crictl_meta,
                "binaries": binaries_meta,
                "checks": list(checks),
                "cleanup": cleanup_report,
                "summary": {
                    "total": len(checks),
                    "passed": passed_count,
                    "failed": failed_count,
                    "skipped": skipped_count,
                },
            }
            return rc, report

        # ONE commit point shared by the report file and the exit status (signals
        # stay deferred until after the commit; post-commit signals are absorbed).
        return publish_final_report(
            Path(cfg.report_json) if cfg.report_json else None,
            build_report,
            guard,
            io=cfg.report_io,
        )
    finally:
        if not restore_signal_handlers:
            # Switch to SIG_IGN while the guard still defers (no window in
            # which a default/killing disposition or a raising handler is live).
            _absorb_post_commit_signals()
            guard._installed = False
        if shielded:
            guard._exit_defer(reraise=False)
        guard.uninstall()


# ---------------------------------------------------------------------------
# Hermetic `--self-test` & Mutation-Killing Suite (Zero network/cluster/sudo)
# ---------------------------------------------------------------------------

FAKE_CRICTL_SCRIPT = r'''#!/usr/bin/env python3
"""Hermetic fake `crictl` binary for `tools/crictl/test_crictl.py --self-test`.

Emulates upstream `kubernetes-sigs/cri-tools v1.34.0` output contracts,
including streaming `exec` of a non-zero remote command: remote stdout/stderr
are relayed verbatim, then the CLI error (naming the container ID) is
`logrus.Fatal`-ed (non-TTY text formatter) and crictl exits 1. `inspect`
renders `status.createdAt` as RFC3339Nano. Without `--config` it emits the
host-config warning on stderr (as crictl does when `/etc/crictl.yaml` is
missing); every argv is appended to `FAKE_CRICTL_ARGV_LOG`."""
import datetime
import json
import os
import signal
import sys
from pathlib import Path

STATE_FILE = Path(os.environ["FAKE_CRI_STATE"])
DELEGATED_EP = os.environ["FAKE_DELEGATED_EP"]
NATIVE_EP = os.environ["FAKE_NATIVE_EP"]
MUTATION = os.environ.get("FAKE_CRICTL_MUTATION", "")
ARGV_LOG = os.environ.get("FAKE_CRICTL_ARGV_LOG", "")


def rfc3339nano(ns):
    ns = int(ns)
    dt = datetime.datetime.fromtimestamp(ns // 1_000_000_000, tz=datetime.timezone.utc)
    frac = f"{ns % 1_000_000_000:09d}".rstrip("0")
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + (f".{frac}" if frac else "") + "Z"


def load_state():
    return json.loads(STATE_FILE.read_text(encoding="utf-8"))


def save_state(st):
    STATE_FILE.write_text(json.dumps(st), encoding="utf-8")


def main():
    args = sys.argv[1:]
    endpoint = ""
    i = 0
    rest = []
    image_endpoint = None
    config = None
    if ARGV_LOG:
        with open(ARGV_LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(args) + "\n")
    while i < len(args):
        if rest:
            # Global flags precede the subcommand (urfave/cli): pass the rest through.
            rest.append(args[i])
            i += 1
            continue
        if args[i] in ("--config", "-c") and i + 1 < len(args):
            config = args[i + 1]
            i += 2
            continue
        if args[i] == "--runtime-endpoint" and i + 1 < len(args):
            endpoint = args[i + 1]
            i += 2
            continue
        if args[i].startswith("--runtime-endpoint="):
            endpoint = args[i].split("=", 1)[1]
            i += 1
            continue
        if args[i] == "--image-endpoint" and i + 1 < len(args):
            image_endpoint = args[i + 1]
            i += 2
            continue
        rest.append(args[i])
        i += 1

    if config is None:
        # Host-config dependence: crictl v1.34.0 warns when /etc/crictl.yaml is absent.
        sys.stderr.write(
            'time="2026-12-06T00:00:00Z" level=warning msg="Config \\"/etc/crictl.yaml\\" '
            'does not exist, trying next: \\"/usr/bin/crictl.yaml\\""\n'
        )
    else:
        try:
            cfg_text = Path(config).read_text(encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f'time="2026-12-06T00:00:00Z" level=fatal msg="load config file: {exc}"\n')
            return 1
        if f"runtime-endpoint: {json.dumps(DELEGATED_EP)}" not in cfg_text or "debug: false" not in cfg_text:
            sys.stderr.write('time="2026-12-06T00:00:00Z" level=fatal msg="unexpected crictl config"\n')
            return 1

    if not rest:
        sys.stderr.write("missing command\n")
        return 2
    cmd = rest[0]
    sub = rest[1:]

    # Native socket has NO CRI facade unless mutation M28 injects a bogus facade.
    if endpoint == NATIVE_EP:
        if MUTATION == "native_exposes_cri_facade":
            if cmd == "version":
                sys.stdout.write(
                    "Version: 0.1.0\nRuntimeName: rustkube-rt-fake-facade\n"
                    "RuntimeVersion: 0.1.0\nRuntimeApiVersion: v1\n"
                )
                return 0
            if cmd == "pods":
                sys.stdout.write(json.dumps({"items": []}) + "\n")
                return 0
        sys.stderr.write(
            f"FATA[0000] validate service connection: validate CRI v1 runtime API for endpoint {endpoint!r}: "
            "rpc error: code = Unavailable desc = connection error: protocol not supported (SOCK_SEQPACKET)\n"
        )
        return 1

    if endpoint != DELEGATED_EP or image_endpoint not in (None, DELEGATED_EP):
        sys.stderr.write(f"unknown runtime endpoint: {endpoint}\n")
        return 1

    st = load_state()

    if cmd == "version":
        if MUTATION == "sigint_parent_on_version":
            os.kill(os.getppid(), signal.SIGINT)
        if MUTATION == "version_empty":
            return 0
        if MUTATION == "version_nonzero":
            sys.stderr.write("runtime unavailable\n")
            return 1
        if MUTATION == "version_v1alpha2":
            sys.stdout.write(
                "Version: 0.1.0\nRuntimeName: containerd\n"
                "RuntimeVersion: 2.0.0\nRuntimeApiVersion: v1alpha2\n"
            )
            return 0
        sys.stdout.write(
            "Version: 0.1.0\nRuntimeName: containerd\n"
            "RuntimeVersion: 2.0.5\nRuntimeApiVersion: v1\n"
        )
        return 0

    if cmd == "pods":
        if MUTATION == "pods_empty":
            return 0
        if MUTATION == "pods_truncated":
            sys.stdout.write('{"items": [{"id": "sb-1"')
            return 0
        if MUTATION == "pods_trailing_garbage":
            sys.stdout.write(json.dumps({"items": st["sandboxes"]}) + "\nTRAILING_JUNK\n")
            return 0
        if MUTATION == "pods_missing_items":
            sys.stdout.write(json.dumps({"sandboxes": st["sandboxes"]}) + "\n")
            return 0
        items = json.loads(json.dumps(st["sandboxes"]))
        for sb in items:
            if sb["id"] == st["target_sandbox_id"]:
                if MUTATION == "pods_not_ready":
                    sb["state"] = "SANDBOX_NOTREADY"
                elif MUTATION == "pods_uid_mismatch":
                    sb["labels"]["io.kubernetes.pod.uid"] = "00000000-wrong-uid"
                elif MUTATION == "pods_missing_managed_label":
                    sb["labels"].pop("io.rustkube.managed", None)
                elif MUTATION == "pods_wrong_namespace_label":
                    sb["labels"]["io.kubernetes.pod.namespace"] = "wrong-ns"
                elif MUTATION == "pods_wrong_runtime_handler":
                    sb["runtimeHandler"] = "wrong-handler"
                elif MUTATION == "pods_stale_baseline_id":
                    sb["id"] = st["baseline_sandbox_id"]
        sys.stdout.write(json.dumps({"items": items}) + "\n")
        return 0

    if cmd == "ps":
        if MUTATION == "ps_truncated":
            sys.stdout.write('{"containers": [')
            return 0
        pod_filter = None
        j = 0
        while j < len(sub):
            if sub[j] == "--pod" and j + 1 < len(sub):
                pod_filter = sub[j + 1]
                j += 2
                continue
            j += 1
        containers = json.loads(json.dumps(st["containers"]))
        if pod_filter is not None and MUTATION != "ps_pod_leaks_foreign":
            containers = [c for c in containers if c["podSandboxId"] == pod_filter]
        for c in containers:
            if c["id"] == st["target_container_id"]:
                if MUTATION == "ps_wrong_sandbox_id":
                    c["podSandboxId"] = "sb-foreign-999"
                elif MUTATION == "ps_missing_container_name_label":
                    c["labels"].pop("io.kubernetes.container.name", None)
                elif MUTATION == "ps_missing_rk_cid_label":
                    c["labels"].pop("io.rustkube.container-id", None)
                elif MUTATION == "ps_stale_baseline_id":
                    c["id"] = st["baseline_container_id"]
                elif MUTATION == "ps_exited_state":
                    c["state"] = "CONTAINER_EXITED"
        sys.stdout.write(json.dumps({"containers": containers}) + "\n")
        return 0

    if cmd == "logs":
        tail_n = None
        timestamps = False
        cid = ""
        j = 0
        while j < len(sub):
            if sub[j] == "--tail" and j + 1 < len(sub):
                tail_n = int(sub[j + 1])
                j += 2
                continue
            if sub[j] in ("-t", "--timestamps"):
                timestamps = True
                j += 1
                continue
            cid = sub[j]
            j += 1
        if cid not in st["logs"]:
            sys.stderr.write(f"FATA[0000] container {cid!r} not found\n")
            return 1
        entries = list(st["logs"][cid])
        if MUTATION == "logs_missing_stderr_line":
            entries = [e for e in entries if e.get("stream", "stdout") != "stderr"]
        if MUTATION == "logs_non_monotonic_timestamps" and len(entries) >= 3:
            entries = [dict(e) for e in entries]
            entries[2]["ts"] = "2026-12-06T00:00:00.000000001Z"
        if tail_n is not None and MUTATION != "logs_ignore_tail":
            entries = entries[-tail_n:]
        for e in entries:
            line = f"{e['ts']} {e['msg']}\n" if (timestamps and MUTATION != "logs_omit_timestamps") else f"{e['msg']}\n"
            stream = e.get("stream", "stdout")
            if MUTATION == "logs_stderr_bled_into_stdout":
                stream = "stdout"
            if stream == "stderr":
                sys.stderr.write(line)
            else:
                sys.stdout.write(line)
        return 0

    if cmd == "exec":
        if not sub:
            sys.stderr.write("missing container id\n")
            return 2
        cid = sub[0]
        known_ids = {c["id"] for c in st["containers"]}
        if cid not in known_ids:
            if MUTATION == "exec_bogus_succeeds":
                return 0
            sys.stderr.write(f"FATA[0000] container {cid!r} not found\n")
            return 1
        cmd_str = " ".join(sub[1:])
        is_fail = "exit 42" in cmd_str
        diag = ""
        if is_fail:
            out_s = "RK_CRICTL_EXEC_FAIL_STDOUT\n"
            err_s = "RK_CRICTL_EXEC_FAIL_STDERR\n"
            # Upstream cri-tools v1.34.0: `execing command in container: command
            # terminated with exit code 42` returned as CLI error -> logrus.Fatal -> rc 1.
            rc = 1
            # cri-tools v1.34.0 cmd/crictl/exec.go names the container ID.
            diag = (
                f'time="2026-12-06T00:00:05Z" level=fatal msg="execing command in container {cid}: '
                'command terminated with exit code 42"\n'
            )
            if MUTATION == "exec_mask_nonzero_zero":
                rc, diag = 0, ""
            elif MUTATION == "exec_collapse_nonzero_one":
                rc, diag = 1, ""
            elif MUTATION == "exec_diag_wrong_status":
                diag = diag.replace("exit code 42", "exit code 1")
            elif MUTATION == "exec_fail_missing_stderr_payload":
                err_s = ""
            elif MUTATION == "exec_fail_missing_stdout_payload":
                out_s = ""
            elif MUTATION == "exec_legacy_exact_42":
                rc, diag = 42, ""
        else:
            out_s = "RK_CRICTL_EXEC_STDOUT_OK\n"
            err_s = "RK_CRICTL_EXEC_STDERR_OK\n"
            rc = 0
        if MUTATION == "exec_merge_stderr_stdout":
            sys.stdout.write(out_s + err_s)
            sys.stderr.write(diag)
            return rc
        sys.stdout.write(out_s)
        sys.stderr.write(err_s + diag)
        return rc

    if cmd == "images":
        if MUTATION == "images_empty":
            sys.stdout.write(json.dumps({"images": []}) + "\n")
            return 0
        if MUTATION == "images_nonzero":
            sys.stderr.write("FATA[0000] listing images: image service unavailable\n")
            return 1
        imgs = json.loads(json.dumps(st["images"]))
        if MUTATION == "images_missing_target":
            imgs = [im for im in imgs if im["id"] != "sha256:testapp"]
        sys.stdout.write(json.dumps({"images": imgs}) + "\n")
        return 0

    if cmd == "inspect":
        cid = sub[-1] if sub else ""
        match = [c for c in st["containers"] if c["id"] == cid]
        if not match:
            if MUTATION == "inspect_bogus_succeeds":
                sys.stdout.write(json.dumps({"status": {}}) + "\n")
                return 0
            sys.stderr.write(f'time="2026-12-06T00:00:05Z" level=fatal msg="no such container {cid}"\n')
            return 1
        c = json.loads(json.dumps(match[0]))
        status = {
            "id": c["id"],
            "metadata": c["metadata"],
            "state": c["state"],
            # Upstream v1.34.0 `crictl inspect` renders timestamps as RFC3339Nano.
            "createdAt": rfc3339nano(c["createdAt"]),
            "startedAt": rfc3339nano(c["createdAt"]),
            "image": c["image"],
            "imageRef": c["imageRef"],
            "labels": c["labels"],
            "annotations": c["annotations"],
        }
        if MUTATION == "inspect_wrong_state":
            status["state"] = "CONTAINER_EXITED"
        if MUTATION == "inspect_wrong_id":
            status["id"] = "ctr-someone-else"
        if MUTATION == "inspect_created_at_bogus":
            status["createdAt"] = "not-a-timestamp"
        if MUTATION == "inspect_created_at_empty":
            status["createdAt"] = ""
        if MUTATION == "inspect_created_at_zero_time":
            status["createdAt"] = "0001-01-01T00:00:00Z"
        sys.stdout.write(json.dumps({"status": status, "info": {"sandboxID": c["podSandboxId"], "pid": 4242}}) + "\n")
        return 0

    if cmd == "stats":
        want = None
        j = 0
        while j < len(sub):
            if sub[j] == "--id" and j + 1 < len(sub):
                want = sub[j + 1]
                j += 2
                continue
            j += 1
        if MUTATION == "stats_empty":
            sys.stdout.write(json.dumps({"stats": []}) + "\n")
            return 0
        out = []
        for c in st["containers"]:
            if want is not None and c["id"] != want and MUTATION != "stats_leaks_foreign":
                continue
            ent = {
                "attributes": {"id": c["id"], "metadata": c["metadata"], "labels": c["labels"], "annotations": {}},
                "cpu": {"timestamp": "1764980010000000000", "usageCoreNanoSeconds": {"value": "12345678"}},
                "memory": {"timestamp": "1764980010000000000", "workingSetBytes": {"value": "1048576"}},
                "writableLayer": {"timestamp": "1764980010000000000", "usedBytes": {"value": "4096"}},
            }
            if MUTATION == "stats_missing_memory":
                ent.pop("memory")
            out.append(ent)
        sys.stdout.write(json.dumps({"stats": out}) + "\n")
        return 0

    if cmd in ("stop", "rm"):
        cid = sub[0] if sub else ""
        if cmd == "rm" and MUTATION == "cleanup_leak_container":
            return 0
        if cmd == "rm" and MUTATION == "sigterm_parent_on_cleanup_rm":
            os.kill(os.getppid(), signal.SIGTERM)
        if cmd == "rm":
            st["containers"] = [c for c in st["containers"] if c["id"] != cid]
            save_state(st)
        return 0

    if cmd in ("stopp", "rmp"):
        sid = sub[0] if sub else ""
        if cmd == "rmp":
            st["sandboxes"] = [s for s in st["sandboxes"] if s["id"] != sid]
            save_state(st)
        return 0

    sys.stderr.write(f"unsupported fake crictl subcommand: {cmd}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
'''

FAKE_RUSTKUBE_SCRIPT = r'''#!/usr/bin/env python3
"""Hermetic fake `rustkube` binary implementing the `rustkube ctl` native-runtime
inspection contract for `tools/crictl/test_crictl.py --self-test`."""
import json
import os
import sys
from pathlib import Path

STATE_FILE = Path(os.environ["FAKE_NATIVE_STATE"])
NATIVE_SOCK = os.environ["FAKE_NATIVE_SOCK"]
MUTATION = os.environ.get("FAKE_RUSTKUBE_MUTATION", "")

TOP_HELP = """usage: rustkube <command> ...

commands:
  ctl snapshot save|restore|verify|status   portable, checksummed store snapshots
  ctl pods --runtime-socket PATH [-o json]  list native rustkube-rt pod sandboxes
  ctl ps --all --runtime-socket PATH [-o json]  list native rustkube-rt containers
  ctl logs --runtime-socket PATH [--tail N] [--timestamps] <ID>  read native container logs
  ctl exec --runtime-socket PATH <ID> -- CMD...  execute command in native container
  server --single-node [OPTIONS]            run the single-node server
  agent [OPTIONS]                           join a control plane as a worker node

Note: the native rustkube-rt runtime (/run/rustkube/rt.sock) has no CRI server facade by design.
"""

SUB_HELP = {
    "pods": "usage: rustkube ctl pods --runtime-socket /run/rustkube/rt.sock [-o json]\n",
    "ps": "usage: rustkube ctl ps --all --runtime-socket /run/rustkube/rt.sock [-o json]\n",
    "logs": "usage: rustkube ctl logs --runtime-socket /run/rustkube/rt.sock [--tail N] [-t|--timestamps] <ID>\n",
    "exec": "usage: rustkube ctl exec --runtime-socket /run/rustkube/rt.sock <ID> -- CMD...\n",
}


def wants_json(argv):
    for i, a in enumerate(argv):
        if a in ("-o", "--output") and i + 1 < len(argv) and argv[i + 1] == "json":
            return True
        if a in ("-o=json", "--output=json"):
            return True
    return False


def main():
    argv0 = sys.argv[0]
    if argv0.startswith("/proc/self/fd/"):
        # Exec-by-FD of a shebang script: the kernel hands the interpreter the
        # `/proc/self/fd/N` path; recover the staged multicall name from it
        # (a sealed memfd reads back as `/memfd:<name> (deleted)`).
        argv0 = os.readlink(argv0)
        if argv0.startswith("/memfd:"):
            argv0 = argv0[len("/memfd:"):]
            if argv0.endswith(" (deleted)"):
                argv0 = argv0[: -len(" (deleted)")]
    prog = Path(argv0).name
    args = sys.argv[1:]
    if prog == "rustkube-ctl":
        args = ["ctl"] + args

    if not args or args[0] in ("-h", "--help", "help"):
        txt = TOP_HELP
        if MUTATION == "ctl_help_missing_logs_exec":
            txt = "\n".join(
                ln for ln in txt.splitlines() if "ctl logs" not in ln and "ctl exec" not in ln
            ) + "\n"
        sys.stdout.write(txt)
        return 0

    if args[0] in ("-V", "--version", "version"):
        sys.stdout.write("rustkube 0.1.0-fake\n")
        return 0

    if args[0] != "ctl":
        sys.stderr.write("unknown command\n")
        return 2

    rest = args[1:]
    if not rest or rest[0] in ("-h", "--help"):
        txt = TOP_HELP
        if MUTATION == "ctl_help_missing_logs_exec":
            txt = "\n".join(
                ln for ln in txt.splitlines() if "ctl logs" not in ln and "ctl exec" not in ln
            ) + "\n"
        sys.stdout.write(txt)
        return 0

    sub = rest[0]
    sargs = rest[1:]
    if sub not in SUB_HELP:
        if wants_json(rest):
            if MUTATION == "ctl_bad_usage_error":
                sys.stderr.write("bad usage\n")
                return 1
            sys.stdout.write(
                json.dumps(
                    {
                        "ok": False,
                        "command": "ctl",
                        "error": {
                            "kind": "usage",
                            "exit_code": 2,
                            "message": f"unknown ctl subcommand {sub!r}",
                        },
                    }
                )
                + "\n"
            )
            return 2
        sys.stderr.write(f"rustkube: unknown ctl subcommand {sub!r}\n")
        return 2

    if any(a in ("-h", "--help") for a in sargs):
        sys.stdout.write(SUB_HELP[sub])
        return 0

    sock = ""
    tail_n = None
    timestamps = False
    pos = []
    i = 0
    while i < len(sargs):
        a = sargs[i]
        if a == "--":
            pos.extend(sargs[i + 1 :])
            break
        if a == "--runtime-socket" and i + 1 < len(sargs):
            sock = sargs[i + 1]
            i += 2
            continue
        if a == "--tail" and i + 1 < len(sargs):
            tail_n = int(sargs[i + 1])
            i += 2
            continue
        if a in ("-t", "--timestamps"):
            timestamps = True
            i += 1
            continue
        if a in ("-a", "--all"):
            i += 1
            continue
        if a in ("-o", "--output") and i + 1 < len(sargs):
            i += 2
            continue
        if a in ("-o=json", "--output=json"):
            i += 1
            continue
        pos.append(a)
        i += 1

    if sock != NATIVE_SOCK:
        sys.stderr.write(f"unexpected native socket: {sock!r}\n")
        return 1

    st = json.loads(STATE_FILE.read_text(encoding="utf-8"))

    if sub == "pods":
        if MUTATION == "ctl_pods_ok_false":
            sys.stdout.write(json.dumps({"ok": False, "items": []}) + "\n")
            return 0
        sys.stdout.write(json.dumps({"ok": True, "items": st["sandboxes"]}) + "\n")
        return 0

    if sub == "ps":
        sys.stdout.write(json.dumps({"ok": True, "containers": st["containers"]}) + "\n")
        return 0

    if sub == "logs":
        cid = pos[0] if pos else ""
        if cid not in st["logs"]:
            sys.stderr.write(f"container {cid!r} not found\n")
            return 1
        entries = list(st["logs"][cid])
        if tail_n is not None:
            entries = entries[-tail_n:]
        for e in entries:
            line = f"{e['ts']} {e['msg']}\n" if timestamps else f"{e['msg']}\n"
            if e.get("stream", "stdout") == "stderr":
                sys.stderr.write(line)
            else:
                sys.stdout.write(line)
        return 0

    if sub == "exec":
        if not pos:
            sys.stderr.write("missing container id\n")
            return 2
        cid = pos[0]
        known = {c["id"] for c in st["containers"]}
        if cid not in known:
            sys.stderr.write(f"container {cid!r} not found\n")
            return 1
        cmd_str = " ".join(pos[1:])
        is_fail = "exit 42" in cmd_str
        if is_fail:
            sys.stdout.write("RK_CRICTL_EXEC_FAIL_STDOUT\n")
            sys.stderr.write("RK_CRICTL_EXEC_FAIL_STDERR\n")
            if MUTATION == "ctl_exec_mask_nonzero":
                return 0
            return 42
        sys.stdout.write("RK_CRICTL_EXEC_STDOUT_OK\n")
        sys.stderr.write("RK_CRICTL_EXEC_STDERR_OK\n")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
'''

FIXTURE_DOC_SOURCE_GOOD = """\
//! # `rustkube` — multicall binary with native runtime inspection
//!
//! Native `rustkube-rt` inspection commands (the native runtime has no CRI
//! server facade by design; use `/run/rustkube/rt.sock` via `--runtime-socket`):
//!
//! - `rustkube ctl pods --runtime-socket /run/rustkube/rt.sock [-o json]`
//! - `rustkube ctl ps -a --runtime-socket /run/rustkube/rt.sock [-o json]`
//! - `rustkube ctl logs --runtime-socket /run/rustkube/rt.sock [--tail N] [-t] <ID>`
//! - `rustkube ctl exec --runtime-socket /run/rustkube/rt.sock <ID> -- CMD...`
"""

FIXTURE_DOC_SOURCE_BAD = """\
//! # `rustkube` — snapshot only
//! `rustkube ctl snapshot save <FILE> --data-dir DIR`
"""


def _write_executable(path: Path, content: str) -> str:
    """Write executable script and return its SHA-256 hex digest."""
    data = content.encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    return hashlib.sha256(data).hexdigest()


def _build_fixture_states() -> tuple[dict[str, Any], dict[str, Any]]:
    log_entries = [
        {"ts": "2026-12-06T00:00:01.000000100Z", "stream": "stdout", "msg": DEFAULT_EXPECTED_LOG_LINES[0]},
        {"ts": "2026-12-06T00:00:02.000000200Z", "stream": "stderr", "msg": DEFAULT_EXPECTED_LOG_LINES[1]},
        {"ts": "2026-12-06T00:00:03.000000300Z", "stream": "stdout", "msg": DEFAULT_EXPECTED_LOG_LINES[2]},
        {"ts": "2026-12-06T00:00:04.000000400Z", "stream": "stderr", "msg": DEFAULT_EXPECTED_LOG_LINES[3]},
    ]
    cri_state = {
        "target_sandbox_id": "sb-rk-test-001",
        "target_container_id": "ctr-rk-test-001",
        "baseline_sandbox_id": "sb-baseline-stale-000",
        "baseline_container_id": "ctr-baseline-stale-000",
        "sandboxes": [
            {
                "id": "sb-foreign-k3s-999",
                "metadata": {
                    "name": "coredns-foreign",
                    "uid": "99999999-9999-9999-9999-999999999999",
                    "namespace": "kube-system",
                    "attempt": 0,
                },
                "state": "SANDBOX_READY",
                "createdAt": "1764980000000000000",
                "labels": {
                    LABEL_POD_NAME: "coredns-foreign",
                    LABEL_POD_NAMESPACE: "kube-system",
                    LABEL_POD_UID: "99999999-9999-9999-9999-999999999999",
                },
                "annotations": {},
                "runtimeHandler": "",
            },
            {
                "id": "sb-rk-test-001",
                "metadata": {
                    "name": "cri-gate-pod",
                    "uid": "11111111-2222-3333-4444-555555555555",
                    "namespace": "rk-cri-test",
                    "attempt": 0,
                },
                "state": "SANDBOX_READY",
                "createdAt": "1764980001000000000",
                "labels": {
                    LABEL_MANAGED: "true",
                    LABEL_POD_NAME: "cri-gate-pod",
                    LABEL_POD_NAMESPACE: "rk-cri-test",
                    LABEL_POD_UID: "11111111-2222-3333-4444-555555555555",
                },
                "annotations": {
                    ANNOTATION_HOST_NETWORK: "false",
                    ANNOTATION_SHARE_PID: "false",
                    ANNOTATION_HOSTNAME: "cri-gate-pod",
                },
                "runtimeHandler": "runc",
            },
        ],
        "containers": [
            {
                "id": "ctr-foreign-k3s-999",
                "podSandboxId": "sb-foreign-k3s-999",
                "metadata": {"name": "coredns", "attempt": 0},
                "image": {"image": "coredns/coredns:1.12.0"},
                "imageRef": "sha256:foreign",
                "state": "CONTAINER_RUNNING",
                "createdAt": "1764980000100000000",
                "labels": {
                    LABEL_POD_NAME: "coredns-foreign",
                    LABEL_POD_NAMESPACE: "kube-system",
                    LABEL_POD_UID: "99999999-9999-9999-9999-999999999999",
                    LABEL_CONTAINER_NAME: "coredns",
                },
                "annotations": {},
            },
            {
                "id": "ctr-rk-test-001",
                "podSandboxId": "sb-rk-test-001",
                "metadata": {"name": "app", "attempt": 0},
                "image": {"image": "busybox:1.36"},
                "imageRef": "sha256:testapp",
                "state": "CONTAINER_RUNNING",
                "createdAt": "1764980001500000000",
                "labels": {
                    LABEL_MANAGED: "true",
                    LABEL_POD_NAME: "cri-gate-pod",
                    LABEL_POD_NAMESPACE: "rk-cri-test",
                    LABEL_POD_UID: "11111111-2222-3333-4444-555555555555",
                    LABEL_CONTAINER_NAME: "app",
                    LABEL_CONTAINER_ID: "rk-cid-app-001",
                },
                "annotations": {},
            },
        ],
        "logs": {
            "ctr-rk-test-001": log_entries,
        },
        "images": [
            {
                "id": "sha256:foreign",
                "repoTags": ["registry.k8s.io/coredns/coredns:v1.12.0"],
                "repoDigests": [],
                "size": "21000000",
            },
            {
                "id": "sha256:testapp",
                "repoTags": ["docker.io/library/busybox:1.36"],
                "repoDigests": ["docker.io/library/busybox@sha256:" + "ab" * 32],
                "size": "4261550",
            },
        ],
    }
    native_state = {
        "sandboxes": [
            {
                "pod_uid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "name": "native-gate-pod",
                "namespace": "rk-native-test",
                "ready": True,
                "created_ns": 1764980002000000000,
            }
        ],
        "containers": [
            {
                "id": "rk-native-cid-001",
                "pod_uid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "name": "worker",
                "state": "Running",
                "created_ns": 1764980002500000000,
            }
        ],
        "logs": {
            "rk-native-cid-001": log_entries,
        },
    }
    return cri_state, native_state


def _self_audit_no_bare_asserts() -> None:
    """AST self-audit: guarantee ZERO bare `assert` statements exist in this module."""
    src_path = Path(__file__).resolve()
    tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    expect(
        len(assert_lines) == 0,
        f"bare `assert` statements forbidden (stripped under -O/-OO), found at lines: {assert_lines}",
    )


def _cmd(rc: int, out: str = "", err: str = "") -> CmdResult:
    return CmdResult(argv=["x"], returncode=rc, stdout=out, stderr=err, timed_out=False, duration_s=0.0)


def _expect_gate_error(fn: Any, substr: str, ctx: str) -> None:
    try:
        fn()
    except GateError as exc:
        expect(substr in str(exc), f"{ctx}: expected error containing {substr!r}, got {exc}")
        return
    except Exception as exc:
        raise GateError(
            f"{ctx}: expected GateError containing {substr!r}, got {type(exc).__name__}: {exc}"
        ) from exc
    raise GateError(f"{ctx}: expected GateError containing {substr!r}, but call succeeded")


class _FakeKubeApi:
    """In-process fake Kubernetes pod API for create/reconcile/delete tests."""

    def __init__(self) -> None:
        self.pods: dict[tuple[str, str], dict[str, Any]] = {}
        self.fail_post_after_create = False
        self.signal_on_post: int | None = None
        self.get_override: Any = None
        self.list_override: Any = None
        # POST fails at the transport layer WITHOUT committing; the create
        # commits server-side only after this many list calls (in-flight POST).
        self.defer_commit_lists: int | None = None
        self._deferred: list[Any] | None = None
        # Rewrites the (committed) pod before it is returned by a 201 create.
        self.post_response: Any = None
        # POST answered with this (code, doc) WITHOUT committing anything.
        self.post_reject: tuple[int, dict[str, Any]] | None = None
        self.calls: list[tuple[str, str]] = []
        self._n = 0

    @staticmethod
    def not_found(name: str) -> tuple[int, dict[str, Any]]:
        """Object-level `errors.NewNotFound(pods, name)` Status (with details)."""
        return 404, {
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "reason": "NotFound",
            "code": 404,
            "message": f'pods "{name}" not found',
            "details": {"name": name, "kind": "pods"},
        }

    def add(self, ns: str, name: str, labels: dict[str, str]) -> str:
        self._n += 1
        uid = f"uid-{self._n:04d}"
        self.pods[(ns, name)] = {
            "kind": "Pod",
            "metadata": {"name": name, "namespace": ns, "uid": uid, "labels": dict(labels)},
            "status": {"phase": "Running"},
        }
        return uid

    def request(
        self, method: str, api_path: str, body: dict[str, Any] | None = None, timeout_s: float = 15.0
    ) -> tuple[int, dict[str, Any]]:
        self.calls.append((method, api_path))
        parts = api_path.split("?", 1)
        segs = parts[0].strip("/").split("/")
        ns = segs[3]
        if method == "POST":
            meta = (body or {}).get("metadata", {})
            if self.post_reject is not None:
                return self.post_reject
            if self.defer_commit_lists is not None:
                self._deferred = [ns, meta["name"], meta.get("labels", {}), self.defer_commit_lists]
                raise OSError("timed out reading response; POST may still be in flight")
            self.add(ns, meta["name"], meta.get("labels", {}))
            if self.signal_on_post is not None:
                os.kill(os.getpid(), self.signal_on_post)
            if self.fail_post_after_create:
                raise OSError("connection reset by peer after request was sent")
            resp = json.loads(json.dumps(self.pods[(ns, meta["name"])]))
            if self.post_response is not None:
                resp = self.post_response(resp)
            return 201, resp
        if method == "GET" and len(parts) == 2:
            sel = parts[1].split("=", 1)[1].replace("%2F", "/").replace("%3D", "=")
        if method == "GET" and len(segs) == 5:
            if self._deferred is not None:
                self._deferred[3] -= 1
                if self._deferred[3] <= 0:
                    d_ns, d_name, d_labels, _ = self._deferred
                    self._deferred = None
                    self.add(d_ns, d_name, d_labels)
            if self.list_override is not None:
                return self.list_override
            if len(parts) == 2:
                key, val = sel.split("=", 1)
                items = [
                    p
                    for (pns, _), p in self.pods.items()
                    if pns == ns and p["metadata"]["labels"].get(key) == val
                ]
                return 200, {"kind": "PodList", "items": json.loads(json.dumps(items))}
        if method == "GET" and len(segs) == 6:
            if self.get_override is not None:
                return self.get_override
            pod = self.pods.get((ns, segs[5]))
            if pod is None:
                return self.not_found(segs[5])
            return 200, json.loads(json.dumps(pod))
        if method == "DELETE":
            pod = self.pods.get((ns, segs[5]))
            if pod is None:
                return self.not_found(segs[5])
            want = (body or {}).get("preconditions", {}).get("uid")
            if want and pod["metadata"]["uid"] != want:
                return 409, {"kind": "Status", "code": 409, "reason": "Conflict"}
            del self.pods[(ns, segs[5])]
            return 200, {"kind": "Status", "status": "Success"}
        return 400, {"kind": "Status", "code": 400}


_KUBECONFIG_MULTI_YAML = """\
apiVersion: v1
kind: Config
# kubectl-style multi-cluster kubeconfig; first entries are decoys.
clusters:
- cluster:
    certificate-authority-data: AAAA
    server: https://10.0.0.1:6443
  name: decoy
- cluster:
    certificate-authority: ca/ca.crt  # relative to the kubeconfig directory
    server: "https://127.0.0.1:6443"
  name: rustkube
contexts:
- context:
    cluster: decoy
    user: decoy-admin
  name: decoy@decoy
- context:
    cluster: rustkube
    namespace: default
    user: rk-admin
  name: rk-admin@rustkube
current-context: rk-admin@rustkube
preferences: {}
users:
- name: decoy-admin
  user:
    token: decoy-token
- name: rk-admin
  user:
    client-certificate-data: Q0VSVA==
    client-key-data: 'S0VZ'
"""


def _register_r2_unit_tests(run_unit: Any, make_hermetic_cfg: Any, sandbox: PinnedWorkDir, fake_rk_path: Path) -> None:
    """Unit tests for the Astra R1 P1 blockers (registered into `run_self_test`)."""

    # R1-1: upstream cri-tools v1.34.0 streaming exec non-zero exit contract.
    def test_exec_upstream_contract() -> None:
        ok = _cmd(0, f"{DEFAULT_EXEC_OUT_MARKER}\n", f"{DEFAULT_EXEC_ERR_MARKER}\n")
        bogus = _cmd(1, "", "FATA[0000] not found\n")
        diag = (
            'time="2026-12-06T00:00:05Z" level=fatal msg="execing command in container: '
            'command terminated with exit code 42"'
        )

        def run(fail: CmdResult, allow: bool) -> dict[str, Any]:
            return validate_exec_results(
                ok_res=ok,
                fail_res=fail,
                bogus_res=bogus,
                out_marker=DEFAULT_EXEC_OUT_MARKER,
                err_marker=DEFAULT_EXEC_ERR_MARKER,
                fail_out_marker=DEFAULT_EXEC_FAIL_OUT,
                fail_err_marker=DEFAULT_EXEC_FAIL_ERR,
                allow_upstream_wrapped_exit=allow,
            )

        out42 = f"{DEFAULT_EXEC_FAIL_OUT}\n"
        wrapped = _cmd(1, out42, f"{DEFAULT_EXEC_FAIL_ERR}\n{diag}\n")
        expect_eq(run(wrapped, True)["nonzero_exit_mode"], "upstream-wrapped", "v1.34.0 non-TTY wrapped exit")
        tty = _cmd(1, out42, f"{DEFAULT_EXEC_FAIL_ERR}\nFATA[0000] execing command in container: command terminated with exit code 42\n")
        expect_eq(run(tty, True)["nonzero_exit_mode"], "upstream-wrapped", "TTY logrus wrapped exit")
        exact = _cmd(42, out42, f"{DEFAULT_EXEC_FAIL_ERR}\n")
        expect_eq(run(exact, False)["nonzero_exit_mode"], "exact", "exact propagation")
        expect_eq(run(exact, True)["nonzero_exit_mode"], "exact", "exact propagation (crictl)")
        _expect_gate_error(lambda: run(wrapped, False), "not propagated accurately", "native requires exact")
        _expect_gate_error(lambda: run(_cmd(0, out42, f"{DEFAULT_EXEC_FAIL_ERR}\n"), True), "rc=0", "exit 0 masked")
        _expect_gate_error(lambda: run(_cmd(1, out42, f"{DEFAULT_EXEC_FAIL_ERR}\n"), True), "not propagated accurately", "collapse w/o diag")
        _expect_gate_error(
            lambda: run(_cmd(1, out42, f"{DEFAULT_EXEC_FAIL_ERR}\n{diag.replace('code 42', 'code 4')}\n"), True),
            "not propagated accurately",
            "wrong remote status",
        )
        _expect_gate_error(lambda: run(_cmd(1, out42, f"{diag}\n"), True), "remote stderr payload", "missing stderr payload")
        _expect_gate_error(lambda: run(_cmd(1, "", f"{DEFAULT_EXEC_FAIL_ERR}\n{diag}\n"), True), "stdout payload mismatch", "missing stdout")
        _expect_gate_error(lambda: run(_cmd(124, out42, f"{DEFAULT_EXEC_FAIL_ERR}\n{diag}\n"), True), "clean non-zero exit", "timeout rc")

        # Legacy exact-42 crictl output also passes end-to-end.
        cfg, _ = make_hermetic_cfg("exec-legacy-exact", cri_mutation="exec_legacy_exact_42")
        rc, rep = run_live(cfg)
        expect_eq((rc, rep["verdict"], rep["counts_for_gate"]), (0, "PASS", True), f"legacy exact exec run: {rep.get('fatal_error')}")

    run_unit("r2_exec_upstream_v1_34_nonzero_contract", test_exec_upstream_contract)

    # R1-2/3/4: required probes present; native target omission never PASSes silently.
    def test_required_probes_and_native_target() -> None:
        cfg, _ = make_hermetic_cfg("happy-probes")
        rc, rep = run_live(cfg)
        expect_eq(rc, 0, f"happy run: {rep.get('fatal_error')}")
        by_name = {c["name"]: c for c in rep["checks"]}
        for name in REQUIRED_GATE_CHECKS:
            expect_eq(by_name.get(name, {}).get("status"), "PASS", f"required check {name}")
        expect_eq(rep["required_checks_not_passed"], [], "no missing required checks")
        live = by_name["rustkube_ctl_native_logs_exec"]["detail"]
        expect(bool(live.get("matched_container_id")), "native logs/exec matched container id")

        for tag, kwargs in (
            ("strict-no-target", {"native_target": False}),
            ("strict-no-sock", {"native_socket": None}),
            ("strict-no-ctl", {"ctl_bin": False}),
        ):
            cfg_s, _ = make_hermetic_cfg(tag, **kwargs)
            rc_s, rep_s = run_live(cfg_s)
            expect(rc_s != 0, f"{tag}: strict skip must exit non-zero")
            expect_eq((rep_s["verdict"], rep_s["counts_for_gate"]), ("FAIL", False), f"{tag} verdict")
            expect_eq(rep_s["summary"]["skipped"], 0, f"{tag}: strict mode never reports SKIP")

        cfg_ns, _ = make_hermetic_cfg("nonstrict-no-target", strict=False, native_target=False)
        rc_ns, rep_ns = run_live(cfg_ns)
        expect_eq(rc_ns, 0, f"non-strict no-target executes: {rep_ns.get('fatal_error')}")
        expect_eq(rep_ns["counts_for_gate"], False, "non-strict no-target counts_for_gate")
        skipped = {c["name"]: c["status"] for c in rep_ns["checks"]}
        expect_eq(skipped.get("rustkube_ctl_native_logs_exec"), "SKIP", "explicit native logs/exec SKIP")
        expect(
            "native-ctl-logs-exec-not-exercised" in rep_ns["gate_ineligible_reasons"],
            "native logs/exec omission recorded as gate-ineligible",
        )

        g = SignalGuard()
        reg = ProcessRegistry(g)
        _expect_gate_error(
            lambda: validate_rustkube_ctl_native(
                str(fake_rk_path),
                reg,
                native_socket_path=str(sandbox.path / "rt.sock"),
                native_target=None,
                expected_log_lines=list(DEFAULT_EXPECTED_LOG_LINES),
                tail_n=2,
                env={**os.environ, "FAKE_NATIVE_STATE": "/nonexistent", "FAKE_NATIVE_SOCK": str(sandbox.path / "rt.sock")},
            ),
            "refusing to skip silently",
            "socket without native target",
        )
        expect_eq(reg.terminate_all(grace_s=1.0), [], "registry clean after ctl probe")

    run_unit("r2_required_probes_and_native_target_strictness", test_required_probes_and_native_target)

    # R1-5: signals during cleanup / body publish INTERRUPTED atomically and exit 143/130.
    def test_signal_reports() -> None:
        g = SignalGuard()
        g.install()
        try:
            with g.defer(reraise=False):
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(0.01)
            expect_eq(g.cancelled_signal, signal.SIGTERM, "deferred SIGTERM recorded without raising")
        finally:
            g.uninstall()
        g2 = SignalGuard()
        g2.install()
        raised = False
        try:
            with g2.defer():
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(0.01)
        except Interrupted:
            raised = True
        finally:
            g2.uninstall()
        expect(raised, "default defer() re-raises the deferred signal")

        prev_term = signal.getsignal(signal.SIGTERM)
        rep_file = sandbox.path / "sigterm-cleanup-report.json"
        write_report_atomic(rep_file, {"verdict": "PASS", "counts_for_gate": True})
        cfg, cri_st_file = make_hermetic_cfg("sigterm-cleanup", cri_mutation="sigterm_parent_on_cleanup_rm", rep_path=rep_file)
        rc, rep = run_live(cfg)
        expect_eq(rc, 143, f"SIGTERM during cleanup exit code ({rep.get('fatal_error')})")
        expect_eq((rep["verdict"], rep["counts_for_gate"]), ("INTERRUPTED", False), "SIGTERM cleanup verdict")
        on_disk = json.loads(rep_file.read_text(encoding="utf-8"))
        expect_eq(on_disk["verdict"], "INTERRUPTED", "prior PASS report overwritten by INTERRUPTED")
        expect_eq(on_disk["exit_code"], 143, "report exit_code")
        expect_eq(rep["cleanup"]["ok"], True, f"cleanup completed despite SIGTERM: {rep['cleanup']['errors']}")
        post = json.loads(cri_st_file.read_text(encoding="utf-8"))
        expect("ctr-rk-test-001" not in [c["id"] for c in post["containers"]], "cleanup continued after SIGTERM")
        expect(signal.getsignal(signal.SIGTERM) == prev_term, "SIGTERM handler restored")

        cfg2, _ = make_hermetic_cfg("sigint-body", cri_mutation="sigint_parent_on_version")
        rc2, rep2 = run_live(cfg2)
        expect_eq(rc2, 130, f"SIGINT during probes exit code ({rep2.get('fatal_error')})")
        expect_eq((rep2["verdict"], rep2["counts_for_gate"]), ("INTERRUPTED", False), "SIGINT verdict")
        expect_eq(rep2["cleanup"]["ok"], True, f"SIGINT cleanup ok: {rep2['cleanup']['errors']}")

        bad_rep = sandbox.path / "report-is-dir"
        os.mkdir(bad_rep, 0o700)
        cfg3, _ = make_hermetic_cfg("bad-report", rep_path=bad_rep)
        rc3, rep3 = run_live(cfg3)
        expect(rc3 != 0 and rep3["verdict"] != "PASS", "unwritable report path must not yield PASS/rc=0")

    run_unit("r2_signal_during_cleanup_publishes_interrupted", test_signal_reports)

    # R1-6/7: ambiguous POST reconciled by run label; strict proof of deletion.
    def test_pod_lifecycle() -> None:
        ns = "rk-cri-test"
        spec = {"metadata": {"name": "p1", "namespace": ns, "labels": {GATE_LABEL: GATE_ID, GATE_RUN_LABEL: "run-a"}}}
        api = _FakeKubeApi()
        api.fail_post_after_create = True
        api.add(ns, "foreign", {GATE_RUN_LABEL: "run-a"})  # lacks gate label: never adopted
        ledger = CleanupLedger()
        g = SignalGuard()
        raised = False
        try:
            create_gate_test_pod(api, ledger, g, namespace=ns, name="p1", run_label="run-a", pod_spec=spec, timeout_s=1.0, poll_s=0.01)
        except OSError:
            raised = True
        expect(raised, "ambiguous POST surfaces the transport error")
        expect_eq(ledger.pods, [], "no UID known after ambiguous POST")
        expect_eq(ledger.pending_pods, [(ns, "p1", "run-a")], "pending run-label recorded before POST")
        removed, errs = teardown_gate_test_pods(api, ledger, timeout_s=1.0, verify_timeout_s=0.2, poll_s=0.01, settle_s=0.05)
        expect_eq(errs, [], "reconcile teardown errors")
        expect_eq(len(removed), 1, "orphaned pod reconciled and deleted")
        expect(("rk-cri-test", "p1") not in api.pods, "orphan deleted")
        expect(("rk-cri-test", "foreign") in api.pods, "foreign pod without gate label preserved")

        api2 = _FakeKubeApi()
        api2.signal_on_post = signal.SIGTERM
        ledger2 = CleanupLedger()
        g2 = SignalGuard()
        g2.install()
        interrupted = False
        try:
            spec2 = {"metadata": {"name": "p2", "namespace": ns, "labels": {GATE_LABEL: GATE_ID, GATE_RUN_LABEL: "run-b"}}}
            create_gate_test_pod(api2, ledger2, g2, namespace=ns, name="p2", run_label="run-b", pod_spec=spec2, timeout_s=1.0, poll_s=0.01)
        except Interrupted:
            interrupted = True
        finally:
            g2.uninstall()
        expect(interrupted, "SIGTERM during POST delivered after ledger registration")
        expect_eq(len(ledger2.pods), 1, "pod UID registered despite SIGTERM during create")
        # Astra R4 P1-1: the run-label entry stays pending (claimed UID
        # UNCONFIRMED) until a GET or teardown's label reconcile agrees.
        expect_eq(ledger2.pending_pods, [(ns, "p2", "run-b")], "pending entry kept until the creation UID is confirmed")
        expect_eq(
            ledger2.pending_create_uid.get((ns, "p2", "run-b")), ledger2.pods[0][2], "claimed creation UID recorded"
        )
        removed2, errs2 = teardown_gate_test_pods(api2, ledger2, timeout_s=1.0, verify_timeout_s=0.2, poll_s=0.01, settle_s=0.05)
        expect_eq((len(removed2), errs2, ledger2.pending_pods), (1, [], []), "SIGTERM-created pod confirmed and deleted")

        nf_details = {"name": "p9", "kind": "pods"}
        for code, doc, ok in (
            (404, {"kind": "Status", "status": "Failure", "code": 404, "reason": "NotFound", "details": nf_details}, True),
            (404, {"kind": "Status", "code": 404, "reason": "NotFound", "details": nf_details}, False),
            (404, {"kind": "Status", "status": "Success", "code": 404, "reason": "NotFound", "details": nf_details}, False),
            (404, {"kind": "Status", "code": 404, "reason": "NotFound"}, False),
            (404, {}, False),
            (404, {"kind": "Status", "reason": "NotFound"}, False),
            (404, {"kind": "Status", "code": 404}, False),
            (404, {"code": 404, "reason": "NotFound"}, False),
            (404, "page not found", False),
            (200, {"metadata": {"uid": "other-uid"}}, False),
            (200, {"kind": "Pod", "metadata": {"uid": "other-uid"}}, False),
            (200, {"kind": "Pod", "metadata": {"name": "p9", "namespace": ns, "uid": "other-uid"}}, True),
            (403, {"kind": "Status", "code": 403, "reason": "Forbidden"}, False),
            (500, {"kind": "Status", "code": 500, "reason": "InternalError"}, False),
            (200, {"kind": "Pod", "metadata": {}}, False),
            (200, {"kind": "Pod", "metadata": {"uid": ""}}, False),
            (200, {"kind": "Pod", "metadata": {"name": "p9", "namespace": ns, "uid": "same-uid"}}, False),
            (200, {"kind": "Status", "code": 200}, False),
            (404, {"kind": "Status", "code": 404, "reason": "Forbidden"}, False),
        ):
            expect_eq(is_pod_deletion_proven(code, doc, "same-uid", "p9", ns), ok, f"deletion proof for HTTP {code} {doc}")

        for override in (
            (403, {"kind": "Status", "code": 403, "reason": "Forbidden"}),
            (500, {"kind": "Status", "code": 500}),
            (200, {"kind": "Pod", "metadata": {"name": "p3"}}),
        ):
            api3 = _FakeKubeApi()
            uid3 = api3.add(ns, "p3", {})
            api3.get_override = override
            led3 = CleanupLedger()
            led3.record_pod(ns, "p3", uid3)
            removed3, errs3 = teardown_gate_test_pods(api3, led3, timeout_s=1.0, verify_timeout_s=0.1, poll_s=0.02)
            expect(removed3 == [] and any("deletion not proven" in e for e in errs3), f"HTTP {override[0]} is not proof: {errs3}")

    run_unit("r2_pod_create_reconcile_and_deletion_proof", test_pod_lifecycle)

    # R1-8: pinned workdir FD kept open; FD-anchored deletion; swap detection.
    def test_pinned_workdir_fd() -> None:
        wd = PinnedWorkDir(base_dir=str(sandbox.path), prefix="r2wd-")
        expect(wd.fd >= 0 and wd.base_fd >= 0, "workdir descriptors stay open")
        expect_eq((os.fstat(wd.fd).st_dev, os.fstat(wd.fd).st_ino), wd.dir_id, "pinned fd identity")
        sub = wd.make_subdir("bin")
        nested = sub / "deep" / "deeper"
        os.makedirs(nested)
        (nested / "f").write_text("x", encoding="utf-8")
        outside = sandbox.path / "r2-outside"
        os.mkdir(outside, 0o700)
        (outside / "keep").write_text("keep", encoding="utf-8")
        os.symlink(outside, sub / "link-out")
        g = SignalGuard()
        reg = ProcessRegistry(g)
        reg.pre_spawn_check = wd.verify_pinned
        res = reg.run([sys.executable, "-c", "print('ok')"], timeout_s=10.0)
        expect_eq(res.stdout.strip(), "ok", "spawn under pinned workdir")
        wd.cleanup()
        expect(not wd.path.exists(), "workdir removed")
        expect((outside / "keep").exists(), "symlink target outside workdir untouched")
        expect(wd.fd == -1 and wd.base_fd == -1, "descriptors closed only after removal")

        wd2 = PinnedWorkDir(base_dir=str(sandbox.path), prefix="r2swap-")
        moved = sandbox.path / f"{wd2.name}-moved"
        os.rename(wd2.path, moved)
        os.mkdir(wd2.path, 0o700)
        reg2 = ProcessRegistry(g)
        reg2.pre_spawn_check = wd2.verify_pinned
        _expect_gate_error(lambda: reg2.run([sys.executable, "-c", "pass"]), "changed since creation", "spawn after swap")
        _expect_gate_error(lambda: wd2.cleanup(), "changed since creation", "cleanup after swap")
        expect(wd2.path.is_dir() and moved.is_dir(), "nothing deleted after identity swap")
        os.rmdir(wd2.path)
        os.rename(moved, wd2.path)
        wd2.cleanup()

        untrusted = sandbox.path / "r2-untrusted"
        os.mkdir(untrusted)
        os.chmod(untrusted, 0o777)
        _expect_gate_error(lambda: PinnedWorkDir(base_dir=str(untrusted)), "without the sticky bit", "untrusted parent")
        os.chmod(untrusted, 0o1777)
        PinnedWorkDir(base_dir=str(untrusted)).cleanup()

    run_unit("r2_pinned_workdir_fd_anchored_removal", test_pinned_workdir_fd)

    # R1-9: kubeconfig `current-context` resolution.
    def test_kubeconfig_current_context() -> None:
        kdir = sandbox.path / "r2-kube"
        os.mkdir(kdir, 0o700)
        kc = kdir / "multi.yaml"
        kc.write_text(_KUBECONFIG_MULTI_YAML, encoding="utf-8")
        cfg = _parse_simple_kubeconfig(kc)
        expect_eq(cfg["server"], "https://127.0.0.1:6443", "current-context cluster server")
        expect_eq(cfg["certificate-authority"], str(kdir / "ca/ca.crt"), "relative CA path resolved")
        expect_eq(cfg["client-certificate-data"], "Q0VSVA==", "current-context user cert")
        expect_eq(cfg["client-key-data"], "S0VZ", "single-quoted scalar")
        expect("token" not in cfg, "decoy user token must not leak in")
        expect_eq((cfg["context"], cfg["cluster-name"], cfg["user-name"]), ("rk-admin@rustkube", "rustkube", "rk-admin"), "resolved names")

        doc = parse_yaml_subset(_KUBECONFIG_MULTI_YAML)
        kj = kdir / "multi.json"
        kj.write_text(json.dumps(doc), encoding="utf-8")
        expect_eq(_parse_simple_kubeconfig(kj)["server"], "https://127.0.0.1:6443", "JSON current-context")

        def variant(tag: str, text: str, substr: str) -> None:
            path = kdir / f"{tag}.yaml"
            path.write_text(text, encoding="utf-8")
            _expect_gate_error(lambda: _parse_simple_kubeconfig(path), substr, f"kubeconfig {tag}")

        base = _KUBECONFIG_MULTI_YAML
        variant("no-cc", base.replace("current-context: rk-admin@rustkube\n", ""), "current-context")
        variant("empty-cc", base.replace("current-context: rk-admin@rustkube", 'current-context: ""'), "current-context")
        variant("unresolved-cc", base.replace("current-context: rk-admin@rustkube", "current-context: nope"), "not found")
        variant("dup-ctx", base.replace("name: decoy@decoy", "name: rk-admin@rustkube"), "ambiguous")
        variant("dup-cluster", base.replace("  name: decoy\n", "  name: rustkube\n"), "ambiguous")
        variant("missing-user", base.replace("- name: rk-admin\n", "- name: someone-else\n"), "not found")
        variant("ctx-no-user", base.replace("    namespace: default\n    user: rk-admin\n", "    namespace: default\n"), "missing 'user'")
        variant("anchor", base.replace("server: https://10.0.0.1:6443", "server: &a https://10.0.0.1:6443"), "unsupported YAML")
        variant("block-scalar", base.replace("token: decoy-token", "token: |"), "unsupported YAML")
        variant("dup-key", base.replace("kind: Config\n", "kind: Config\nkind: Config\n"), "duplicate mapping key")

    run_unit("r2_kubeconfig_current_context_resolution", test_kubeconfig_current_context)

    # R1-10: unkillable process group keeps ownership and fails `run`.
    def test_unkillable_pgid_ownership() -> None:
        g = SignalGuard()
        stuck = {"on": True}

        def liveness(pgid: int) -> bool:
            return True if stuck["on"] else _pgid_has_live_procs(pgid)

        reg = ProcessRegistry(g, liveness=liveness, kill_wait_s=0.2)
        _expect_gate_error(
            lambda: reg.run([sys.executable, "-c", "pass"], timeout_s=5.0),
            "still alive after SIGKILL",
            "unkillable PGID",
        )
        owned = reg.owned_pgids()
        expect_eq(len(owned), 1, "unkillable PGID ownership retained")
        expect_eq(reg.leaked_pgids, owned, "leaked PGID recorded")
        errs = reg.terminate_all(grace_s=0.1)
        expect(len(errs) == 1 and "still has live processes" in errs[0], f"teardown reports leak: {errs}")
        stuck["on"] = False
        expect_eq(reg.terminate_all(grace_s=0.5), [], "ownership released once verified gone")
        expect_eq(reg.owned_pgids(), [], "registry empty")

        cfg, _ = make_hermetic_cfg("unkillable", liveness=lambda _pgid: True)
        rc, rep = run_live(cfg)
        expect(rc != 0 and rep["verdict"] == "FAIL", "unkillable PGID fails the run")
        expect(bool(rep["cleanup"]["leaked_pgids"]), "leaked PGIDs reported")
        preserved = rep["cleanup"]["preserved_workdir"]
        expect(bool(preserved) and Path(preserved).is_dir(), "workdir preserved while owned processes remain")

    run_unit("r2_unkillable_process_group_ownership", test_unkillable_pgid_ownership)


class _Patch:
    """Temporarily replace `target.name` (module global or class attribute)."""

    def __init__(self, target: Any, name: str, value: Any) -> None:
        self._target = target
        self._name = name
        self._value = value
        self._old: Any = None

    def __enter__(self) -> None:
        self._old = getattr(self._target, self._name)
        setattr(self._target, self._name, self._value)

    def __exit__(self, _t: Any, _e: Any, _tb: Any) -> None:
        setattr(self._target, self._name, self._old)


def _this_module() -> Any:
    return sys.modules[__name__]


def _expect_mutant_not_stale(
    m_name: str, probe_key: str, patches: list[tuple[Any, str, Any]], probes: dict[str, Any]
) -> None:
    """A harness mutant is STALE (and would be miscounted as killed by the
    `AttributeError` it raises) if its probe or any patched attribute no
    longer exists. Checked OUTSIDE the kill window so it fails the suite."""
    expect(probe_key in probes, f"stale harness mutant {m_name}: no probe {probe_key!r}")
    for tgt, attr, _val in patches:
        expect(
            hasattr(tgt, attr),
            f"stale harness mutant {m_name}: patched attribute {getattr(tgt, '__name__', tgt)!r}.{attr} does not exist",
        )


class _FaultReportIO(ReportIO):
    """Report-publication fault injector keyed on the payload verdict."""

    def __init__(
        self,
        *,
        signal_on_write: str | None = None,
        fail_write: str | None = None,
        signal_on_fsync_dir: bool = False,
        fail_fsync_dir: bool = False,
    ) -> None:
        self.signal_on_write = signal_on_write
        self.fail_write = fail_write
        self.signal_on_fsync_dir = signal_on_fsync_dir
        self.fail_fsync_dir = fail_fsync_dir
        self.replaced: list[str] = []
        self._final_seen = False

    def write(self, fd: int, data: memoryview) -> int:
        blob = bytes(data)
        if self.signal_on_write and f'"verdict": "{self.signal_on_write}"'.encode() in blob:
            self.signal_on_write = None
            os.kill(os.getpid(), signal.SIGTERM)  # deferred by the shield: recorded only
        if self.fail_write and f'"verdict": "{self.fail_write}"'.encode() in blob:
            raise OSError(errno.ENOSPC, "No space left on device (injected)")
        return os.write(fd, data)

    def replace(self, src: str, dst: str, dir_fd: int) -> None:
        self.replaced.append(src)
        os.replace(src, dst, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)

    def fsync_dir(self, dir_fd: int) -> None:
        # Only the FINAL publication (2nd replace; 1st is INCOMPLETE) is faulted.
        if len(self.replaced) >= 2:
            if self.signal_on_fsync_dir:
                os.kill(os.getpid(), signal.SIGTERM)
            if self.fail_fsync_dir:
                raise OSError(errno.EIO, "Input/output error (injected)")
        os.fsync(dir_fd)


def _mutant_publish_post_commit_recheck(
    report_path: Path | None, build: Any, guard: SignalGuard, *, io: Any = None, max_attempts: int = 4
) -> tuple[int, dict[str, Any]]:
    """R2 behavior: publish FIRST, recheck the signal AFTER the commit."""
    rc, report = 1, {}
    for _ in range(max_attempts):
        sig = guard.cancelled_signal
        rc, report = build(sig)
        if report_path is not None:
            try:
                write_report_atomic(report_path, report, io=io)
            except BaseException as exc:
                report["report_write_error"] = str(exc)
                if rc == 0:
                    rc = 1
                    report["verdict"] = "FAIL"
        if guard.cancelled_signal != sig:
            continue
        break
    return rc, report


def _mutant_reaping_exit_status(pid: int) -> int | None:
    """R2 behavior: observing the leader's exit REAPS it (`poll()`/`communicate()`)."""
    got, status = os.waitpid(pid, os.WNOHANG)
    if got == 0:
        return None
    return os.waitstatus_to_exitcode(status)


def _mutant_old_deletion_proof(code: int, doc: Any, uid: str, *_a: Any) -> bool:
    """R2 behavior: an empty/generic 404 counted as deletion proof."""
    if code == 404:
        if isinstance(doc, dict) and doc.get("kind") == "Status":
            return doc.get("reason") in (None, "NotFound") and doc.get("code") in (None, 404)
        return True
    if code == 200 and isinstance(doc, dict) and doc.get("kind", "Pod") == "Pod":
        meta = doc.get("metadata")
        other = meta.get("uid") if isinstance(meta, dict) else None
        return isinstance(other, str) and bool(other.strip()) and other != uid
    return False


def _mutant_lenient_pod_list(code: int, doc: Any, context: str) -> list[dict[str, Any]]:
    """R2 behavior: any HTTP 200 object is a list; missing `items` == empty."""
    expect(code == 200 and isinstance(doc, dict), f"{context}: HTTP {code}")
    items = doc.get("items") or []
    return [it for it in items if isinstance(it, dict) and isinstance(it.get("metadata"), dict)]


def _mutant_labels_only_match(meta: dict[str, Any], namespace: str, name: str, run_label: str) -> bool:
    """R2 behavior: adopt any pod carrying both labels, whatever its name."""
    labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else {}
    return labels.get(GATE_RUN_LABEL) == run_label and labels.get(GATE_LABEL) == GATE_ID


def _mutant_crictl_argv_no_config(crictl_bin: str, config_path: str, endpoint: str, *args: str) -> list[str]:
    """R2 behavior: crictl inherits the HOST config (no `--config`)."""
    return [crictl_bin, "--runtime-endpoint", endpoint, *args]


def _register_r3_tests(
    run_unit: Any,
    make_hermetic_cfg: Any,
    sandbox: PinnedWorkDir,
    fake_crictl_path: Path,
    cri_sock_path: str,
    mutation_results: list[dict[str, Any]],
) -> None:
    """Regression tests for the 12 Astra R2 P1 blockers (+2 P2s), each paired
    with a HARNESS mutant that re-introduces the R2 defect through a seam; the
    mutant is killed iff its probe fails while the mutant is active."""
    mod = _this_module()
    ns = "rk-cri-test"
    target = ExpectedPod(
        name="cri-gate-pod",
        namespace=ns,
        uid="11111111-2222-3333-4444-555555555555",
        container_name="app",
    )
    probes: dict[str, Any] = {}

    # ---- P1-1: `crictl inspect` RFC3339Nano createdAt ----------------------
    def inspect_doc(created: Any) -> str:
        return json.dumps(
            {
                "status": {
                    "id": "ctr-1",
                    "metadata": {"name": "app"},
                    "state": "CONTAINER_RUNNING",
                    "createdAt": created,
                    "labels": {LABEL_POD_UID: target.uid, LABEL_MANAGED: "true"},
                },
                "info": {"sandboxID": "sb-1"},
            }
        )

    def probe_inspect_created_at() -> None:
        for good in (
            "2026-12-06T12:00:00.123456789Z",
            "2026-12-06T12:00:00Z",
            "2026-12-06T06:00:00.5-06:00",
            1764980001500000000,
            "1764980001500000000",
        ):
            validate_crictl_inspect_json(inspect_doc(good), target, "ctr-1", "sb-1")
        for bad, substr in (
            ("", "invalid createdAt"),
            ("bogus", "invalid createdAt"),
            ("2026-13-45T00:00:00Z", "invalid createdAt"),
            ("2026-12-06 12:00:00Z", "invalid createdAt"),
            ("2026-12-06T12:00:00.1234567891Z", "invalid createdAt"),
            ("0001-01-01T00:00:00Z", "after the epoch"),
            (0, "must be positive"),
            (True, "must not be bool"),
            (None, "invalid createdAt"),
        ):
            _expect_gate_error(
                lambda b=bad: validate_crictl_inspect_json(inspect_doc(b), target, "ctr-1", "sb-1"),
                substr,
                f"inspect createdAt {bad!r}",
            )

    probes["p1_01"] = probe_inspect_created_at
    run_unit("r3_p1_01_inspect_rfc3339nano_created_at", probe_inspect_created_at)

    # ---- P1-2: harness-owned crictl config on EVERY invocation -------------
    def probe_crictl_config_everywhere() -> None:
        cfg, _ = make_hermetic_cfg("r3-config")
        argv_log = sandbox.path / f"r3-argv-{secrets.token_hex(3)}.log"
        cfg.env_override["FAKE_CRICTL_ARGV_LOG"] = str(argv_log)
        rc, rep = run_live(cfg)
        expect_eq((rc, rep["verdict"]), (0, "PASS"), f"config run: {rep.get('fatal_error')}")
        conf = rep["crictl"].get("config_path")
        expect(isinstance(conf, str) and bool(conf), "config path recorded")
        conf_p = Path(str(conf))
        expect(
            conf_p.name == CRICTL_CONFIG_NAME
            and conf_p.parent.name.startswith("rkc-")
            and conf_p.parent.parent == sandbox.path,
            f"config lives in the pinned private run workdir: {conf}",
        )
        calls = [json.loads(ln) for ln in argv_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        expect(len(calls) >= 15, f"expected every crictl call to be logged, got {len(calls)}")
        verbs = set()
        for argv in calls:
            expect_eq(argv[:2], ["--config", str(conf)], f"crictl argv lacks harness config: {argv}")
            rest = argv[4:]
            if rest[:1] == ["--image-endpoint"]:
                rest = rest[2:]
            verbs.add(rest[0] if rest else "")
        for verb in ("version", "pods", "ps", "logs", "exec", "images", "inspect", "stats", "rm", "rmp"):
            expect(verb in verbs, f"crictl {verb} invocation not observed with --config")

        txt = render_crictl_config("unix:///run/k3s/containerd/containerd.sock", 30.0)
        for line in (
            'runtime-endpoint: "unix:///run/k3s/containerd/containerd.sock"',
            'image-endpoint: "unix:///run/k3s/containerd/containerd.sock"',
            "timeout: 30",
            "debug: false",
        ):
            expect(line in txt.splitlines(), f"crictl.yaml missing {line!r}")
        _expect_gate_error(lambda: render_crictl_config("tcp://1.2.3.4:1", 5.0), "unix://", "non-unix endpoint")
        _expect_gate_error(lambda: _crictl_argv("crictl", "", "unix:///x.sock", "ps"), "--config", "empty config")

    probes["p1_02"] = probe_crictl_config_everywhere
    run_unit("r3_p1_02_harness_crictl_config_on_every_call", probe_crictl_config_everywhere)

    # ---- P1-3: single report commit point ---------------------------------
    def probe_report_commit_point() -> None:
        # (a) SIGTERM during the PASS temp write, corrective INTERRUPTED write ENOSPC.
        rep_a = sandbox.path / "r3-commit-a.json"
        write_report_atomic(rep_a, {"verdict": "PASS", "counts_for_gate": True})
        cfg_a, _ = make_hermetic_cfg("r3-commit-a", rep_path=rep_a)
        cfg_a.report_io = _FaultReportIO(signal_on_write="PASS", fail_write="INTERRUPTED")
        rc_a, rep = run_live(cfg_a)
        expect_eq((rc_a, rep["verdict"]), (143, "INTERRUPTED"), "signal during PASS write -> 143")
        expect("report_write_error" in rep, "corrective write failure recorded")
        if rep_a.exists():
            disk = json.loads(rep_a.read_text(encoding="utf-8"))
            expect(
                disk.get("verdict") != "PASS" and disk.get("counts_for_gate") is not True,
                f"PASS/counts_for_gate persisted behind exit 143: {disk.get('verdict')}",
            )
        # (b) Signal before commit, writes succeed: INTERRUPTED published ONCE.
        rep_b = sandbox.path / "r3-commit-b.json"
        cfg_b, _ = make_hermetic_cfg("r3-commit-b", rep_path=rep_b)
        cfg_b.report_io = _FaultReportIO(signal_on_write="PASS")
        rc_b, _rep_b = run_live(cfg_b)
        disk_b = json.loads(rep_b.read_text(encoding="utf-8"))
        expect_eq((rc_b, disk_b["verdict"], disk_b["exit_code"]), (143, "INTERRUPTED", 143), "pre-commit signal")
        leftovers = [n for n in os.listdir(sandbox.path) if n.startswith(f".{rep_b.name}.tmp.")]
        expect_eq(leftovers, [], "discarded temp report unlinked")
        # (c) Signal AFTER the commit is absorbed: exit matches committed PASS.
        rep_c = sandbox.path / "r3-commit-c.json"
        cfg_c, _ = make_hermetic_cfg("r3-commit-c", rep_path=rep_c)
        cfg_c.report_io = _FaultReportIO(signal_on_fsync_dir=True)
        rc_c, rep_cc = run_live(cfg_c)
        disk_c = json.loads(rep_c.read_text(encoding="utf-8"))
        expect_eq((rc_c, rep_cc["verdict"], disk_c["verdict"], disk_c["exit_code"]), (0, "PASS", "PASS", 0), "post-commit absorb")
        # (d) Directory fsync failure after replace: no PASS left behind rc!=0.
        rep_d = sandbox.path / "r3-commit-d.json"
        cfg_d, _ = make_hermetic_cfg("r3-commit-d", rep_path=rep_d)
        cfg_d.report_io = _FaultReportIO(fail_fsync_dir=True)
        rc_d, rep_dd = run_live(cfg_d)
        expect_eq((rc_d, rep_dd["verdict"], rep_dd["counts_for_gate"]), (1, "FAIL", False), "dir fsync failure")
        disk_d = json.loads(rep_d.read_text(encoding="utf-8")) if rep_d.exists() else {}
        expect(
            disk_d.get("verdict") != "PASS" and disk_d.get("counts_for_gate") is not True,
            f"unverifiable PASS report retracted after dir fsync failure: {disk_d.get('verdict')}",
        )

    probes["p1_03"] = probe_report_commit_point
    run_unit("r3_p1_03_single_report_commit_point", probe_report_commit_point)

    # ---- P1-4: leader stays unreaped until group signalling finished --------
    def probe_leader_unreaped() -> None:
        g = SignalGuard()
        reg = ProcessRegistry(g)
        seen: list[tuple[int, int, bool]] = []

        def spy_killpg(pgid: int, sig: int) -> None:
            seen.append((pgid, sig, _leader_is_reaped(pgid)))
            os.killpg(pgid, sig)

        reg.killpg = spy_killpg
        res = reg.run(["/bin/sh", "-c", "sleep 30 </dev/null >/dev/null 2>&1 & exit 0"], timeout_s=10.0)
        expect_eq(res.returncode, 0, "leader exit status observed without reaping")
        expect(bool(seen), "stray group member was signalled after the leader exited")
        expect(
            all(not reaped for _p, _s, reaped in seen),
            f"leader reaped before group signal (PGID reuse window): {seen}",
        )
        pgid = seen[0][0]
        expect(_leader_is_reaped(pgid), "leader reaped exactly once as the final step")
        expect(not _pgid_has_live_procs(pgid), "stray member gone")
        seen.clear()
        res2 = reg.run([sys.executable, "-c", "import time; time.sleep(30)"], timeout_s=0.3)
        expect(res2.timed_out and res2.returncode == 124, "timeout path")
        expect(bool(seen) and all(not r for _p, _s, r in seen), f"timeout signals with unreaped leader: {seen}")
        expect_eq(reg.owned_pgids(), [], "registry empty")

    probes["p1_04"] = probe_leader_unreaped
    run_unit("r3_p1_04_leader_unreaped_during_group_signals", probe_leader_unreaped)

    # ---- P1-5: mount-ID check before descending ----------------------------
    def probe_mount_id_guard() -> None:
        expect_eq(_parse_fdinfo_mnt_id("pos:\t0\nflags:\t02\nmnt_id:\t33\n", "t"), 33, "fdinfo parse")
        _expect_gate_error(lambda: _parse_fdinfo_mnt_id("pos:\t0\n", "t"), "no mnt_id", "fdinfo w/o mnt_id")
        _expect_gate_error(lambda: _parse_fdinfo_mnt_id("mnt_id:\tx\n", "t"), "malformed", "bad mnt_id")
        wd = PinnedWorkDir(base_dir=str(sandbox.path), prefix="r3mnt-")
        expect_eq(_fd_mount_id(wd.fd), wd.mnt_id, "live fdinfo mnt_id")
        os.mkdir(wd.path / "bind", 0o700)
        (wd.path / "bind" / "keep").write_text("k", encoding="utf-8")
        bind_ino = os.stat(wd.path / "bind").st_ino
        real = _fd_mount_id

        def bind_mounted(fd: int) -> int:
            return real(fd) + 1000 if os.fstat(fd).st_ino == bind_ino else real(fd)

        def fdinfo_unreadable(fd: int) -> int:
            if os.fstat(fd).st_ino == bind_ino:
                raise GateError(f"/proc/self/fdinfo/{fd}: unreadable (injected)")
            return real(fd)

        with _Patch(mod, "_fd_mount_id", bind_mounted):
            _expect_gate_error(wd.cleanup, "mount ID", "same-fs bind mount")
        expect((wd.path / "bind" / "keep").exists(), "nothing deleted across the bind mount")
        with _Patch(mod, "_fd_mount_id", fdinfo_unreadable):
            _expect_gate_error(wd.cleanup, "unreadable", "fdinfo unreadable fails closed")
        expect((wd.path / "bind" / "keep").exists(), "nothing deleted when mount ID unprovable")
        wd.cleanup()
        expect(not wd.path.exists(), "removed once mount identity proven")

    probes["p1_05"] = probe_mount_id_guard
    run_unit("r3_p1_05_mount_id_checked_before_descent", probe_mount_id_guard)

    # ---- P1-6: rmdir proven by fstat(fd).st_nlink == 0 ---------------------
    def probe_rmdir_nlink() -> None:
        real = _rmdir_at
        wd = PinnedWorkDir(base_dir=str(sandbox.path), prefix="r3nl-")
        os.mkdir(wd.path / "victim", 0o700)

        def swap_child(name: str, dir_fd: int) -> None:
            if name == "victim":
                os.rename(name, "victim-moved", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                os.mkdir(name, 0o700, dir_fd=dir_fd)
            real(name, dir_fd)

        with _Patch(mod, "_rmdir_at", swap_child):
            _expect_gate_error(wd.cleanup, "still linked", "child rmdir removed a decoy")
        expect((wd.path / "victim-moved").is_dir(), "pinned child survived; not marked removed")
        wd.cleanup()

        wd2 = PinnedWorkDir(base_dir=str(sandbox.path), prefix="r3nlr-")
        moved = sandbox.path / f"{wd2.name}-moved"

        def swap_root(name: str, dir_fd: int) -> None:
            if name == wd2.name:
                os.rename(name, moved.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                os.mkdir(name, 0o700, dir_fd=dir_fd)
            real(name, dir_fd)

        with _Patch(mod, "_rmdir_at", swap_root):
            _expect_gate_error(wd2.cleanup, "still linked", "root rmdir removed a decoy")
        expect(moved.is_dir() and not wd2._removed, "pinned workdir not marked removed")
        wd2.release()
        os.rmdir(moved)

    probes["p1_06"] = probe_rmdir_nlink
    run_unit("r3_p1_06_rmdir_nlink_zero_proof", probe_rmdir_nlink)

    # ---- P1-7: exec the SHA-256-verified inode via /proc/self/fd -----------
    def probe_exec_by_fd() -> None:
        d = sandbox.path / f"r3-exec-{secrets.token_hex(3)}"
        os.mkdir(d, 0o700)
        src = d / "src.sh"
        sha = _write_executable(src, "#!/bin/sh\necho ORIGINAL\n")
        stage = d / "stage"
        os.mkdir(stage, 0o700)
        dfd = os.open(stage, _DIR_OPEN_FLAGS)
        staged = stage_verified_binary(
            str(src), stage, "tool", expected_sha256=sha, pinned_table={}, allow_unpinned=False, dst_dir_fd=dfd
        )
        handle = staged.exec_handle
        try:
            expect(handle is not None, "exec handle retained")
            expect_eq(handle.sha256, sha, "exec handle digest")
            reg = ProcessRegistry(SignalGuard())
            reg.register_exec(handle)
            expect(not (stage / "tool").exists(), "no on-disk staged copy exists")
            _write_executable(stage / "tool", "#!/bin/sh\necho EVIL\n")
            res = reg.run([staged.staged_path], timeout_s=10.0)
            expect_eq(res.stdout.strip(), "ORIGINAL", "kernel executed the verified bytes, not the planted path")
            os.unlink(stage / "tool")
        finally:
            if handle is not None:
                handle.close()
            os.close(dfd)

    probes["p1_07"] = probe_exec_by_fd
    run_unit("r3_p1_07_exec_verified_inode_by_fd", probe_exec_by_fd)

    # ---- P1-8 / P1-9 / P1-10: pod reconciliation & deletion proof ----------
    def spec_for(name: str, run: str) -> dict[str, Any]:
        return {"metadata": {"name": name, "namespace": ns, "labels": {GATE_LABEL: GATE_ID, GATE_RUN_LABEL: run}}}

    def probe_exact_pending_match() -> None:
        api = _FakeKubeApi()
        api.fail_post_after_create = True
        api.add(ns, "decoy", {GATE_LABEL: GATE_ID, GATE_RUN_LABEL: "run-x"})
        led = CleanupLedger()
        try:
            create_gate_test_pod(api, led, SignalGuard(), namespace=ns, name="p1", run_label="run-x",
                                 pod_spec=spec_for("p1", "run-x"), timeout_s=1.0, poll_s=0.01)
        except OSError:
            pass
        removed, errs = teardown_gate_test_pods(api, led, timeout_s=1.0, verify_timeout_s=0.2, poll_s=0.01, settle_s=0.05)
        expect_eq((len(removed), errs), (1, []), "only the exact (ns, name) adopted")
        expect((ns, "decoy") in api.pods, "pod with both labels but another name NOT deleted")
        expect((ns, "p1") not in api.pods, "ambiguous create reconciled")
        led2 = CleanupLedger()
        create_gate_test_pod(_FakeKubeApi(), led2, SignalGuard(), namespace=ns, name="p2", run_label="run-y",
                             pod_spec=spec_for("p2", "run-y"), timeout_s=1.0, poll_s=0.01)
        expect_eq((len(led2.pods), led2.pending_pods), (1, []), "pending retired after UID recorded")

    probes["p1_08"] = probe_exact_pending_match
    run_unit("r3_p1_08_pending_pod_exact_name_match", probe_exact_pending_match)

    def ambiguous(api: _FakeKubeApi, name: str, run: str) -> CleanupLedger:
        led = CleanupLedger()
        try:
            create_gate_test_pod(api, led, SignalGuard(), namespace=ns, name=name, run_label=run,
                                 pod_spec=spec_for(name, run), timeout_s=1.0, poll_s=0.01)
        except OSError:
            pass
        expect_eq(led.pending_pods, [(ns, name, run)], "ambiguous create left pending")
        return led

    def probe_inflight_create_settles() -> None:
        api = _FakeKubeApi()
        api.defer_commit_lists = 3
        led = ambiguous(api, "late", "run-late")
        removed, errs = teardown_gate_test_pods(api, led, timeout_s=1.0, verify_timeout_s=0.5, poll_s=0.02, settle_s=0.3)
        expect_eq((len(removed), errs), (1, []), "in-flight create committed later was found and deleted")
        expect((ns, "late") not in api.pods and led.pending_pods == [], "late pod deleted; pending resolved")
        api2 = _FakeKubeApi()
        api2.post_reject = (422, {"kind": "Status", "status": "Failure", "reason": "Invalid", "code": 422})
        led2 = CleanupLedger()
        _expect_gate_error(
            lambda: create_gate_test_pod(api2, led2, SignalGuard(), namespace=ns, name="never", run_label="run-n",
                                         pod_spec=spec_for("never", "run-n"), timeout_s=1.0, poll_s=0.01),
            "HTTP 422",
            "definitively rejected create",
        )
        removed2, errs2 = teardown_gate_test_pods(api2, led2, timeout_s=1.0, verify_timeout_s=0.3, poll_s=0.02, settle_s=0.05)
        expect_eq((removed2, errs2, led2.pending_pods), ([], [], []), "settled absence resolves a definitively rejected create")

    probes["p1_09a"] = probe_inflight_create_settles
    run_unit("r3_p1_09a_inflight_create_bounded_settling", probe_inflight_create_settles)

    def probe_invalid_list_unresolved() -> None:
        for tag, override in (
            ("status-200", (200, {"kind": "Status", "status": "Failure", "message": "etcd timeout"})),
            ("no-kind", (200, {"items": []})),
            ("items-not-list", (200, {"kind": "PodList", "items": {"a": 1}})),
            ("item-not-pod", (200, {"kind": "PodList", "items": ["x"]})),
            ("http-500", (500, {"kind": "Status", "code": 500})),
        ):
            api = _FakeKubeApi()
            api.list_override = override
            led = CleanupLedger()
            led.record_pending_pod(ns, "amb", "run-amb")
            # Definitive POST outcome: ONLY the list validation can block clearance.
            led.set_post_outcome(ns, "amb", "run-amb", POST_OUTCOME_REJECTED)
            removed, errs = teardown_gate_test_pods(api, led, timeout_s=1.0, verify_timeout_s=0.1, poll_s=0.02, settle_s=0.02)
            expect(
                removed == [] and any("unresolved_pods" in e for e in errs) and led.pending_pods == [(ns, "amb", "run-amb")],
                f"{tag}: invalid list must leave the create unresolved: {errs}",
            )

    probes["p1_09b"] = probe_invalid_list_unresolved
    run_unit("r3_p1_09b_invalid_pod_list_unresolved", probe_invalid_list_unresolved)

    def probe_generic_404_not_proof() -> None:
        for override in ((404, {}), (404, {"kind": "Status", "reason": "NotFound"})):
            api = _FakeKubeApi()
            uid = api.add(ns, "p4", {})
            api.get_override = override
            led = CleanupLedger()
            led.record_pod(ns, "p4", uid)
            removed, errs = teardown_gate_test_pods(api, led, timeout_s=1.0, verify_timeout_s=0.1, poll_s=0.02)
            expect(removed == [] and any("deletion not proven" in e for e in errs), f"generic 404 {override} is not proof")
        api_ok = _FakeKubeApi()
        uid_ok = api_ok.add(ns, "p5", {})
        led_ok = CleanupLedger()
        led_ok.record_pod(ns, "p5", uid_ok)
        removed_ok, errs_ok = teardown_gate_test_pods(api_ok, led_ok, timeout_s=1.0, verify_timeout_s=0.2, poll_s=0.02)
        expect_eq((len(removed_ok), errs_ok), (1, []), "real NotFound Status is proof")

    probes["p1_10"] = probe_generic_404_not_proof
    run_unit("r3_p1_10_generic_404_not_deletion_proof", probe_generic_404_not_proof)

    # ---- P1-11 / P1-12: kubeconfig identity & duplicate keys ---------------
    kdir = sandbox.path / f"r3-kube-{secrets.token_hex(3)}"
    os.mkdir(kdir, 0o700)
    user_anchor = "    client-key-data: 'S0VZ'\n"
    cluster_anchor = '    server: "https://127.0.0.1:6443"\n'
    ctx_anchor = "    namespace: default\n"

    def probe_kubeconfig_unsupported_fields() -> None:
        base = _KUBECONFIG_MULTI_YAML
        for tag, anchor, extra in (
            ("as", user_anchor, "    token: tok\n    as: system:admin\n"),
            ("as-groups", user_anchor, "    as-groups:\n    - system:masters\n"),
            ("as-uid", user_anchor, "    as-uid: '0'\n"),
            ("as-user-extra", user_anchor, "    as-user-extra:\n      reason:\n      - x\n"),
            ("exec", user_anchor, "    exec:\n      command: get-token\n"),
            ("auth-provider", user_anchor, "    auth-provider:\n      name: oidc\n"),
            ("tokenFile", user_anchor, "    tokenFile: /tmp/t\n"),
            ("username", user_anchor, "    username: admin\n"),
            ("proxy-url", cluster_anchor, "    proxy-url: http://proxy:3128\n"),
            ("tls-server-name", cluster_anchor, "    tls-server-name: other\n"),
            ("insecure-skip-tls-verify", cluster_anchor, "    insecure-skip-tls-verify: true\n"),
            ("ctx-extensions", ctx_anchor, "    extensions: []\n"),
        ):
            expect(base.count(anchor) == 1, f"anchor for {tag}")
            path = kdir / f"{tag}.yaml"
            path.write_text(base.replace(anchor, anchor + extra), encoding="utf-8")
            _expect_gate_error(lambda p=path: _parse_simple_kubeconfig(p), "unsupported", f"kubeconfig {tag}")
            _expect_gate_error(lambda p=path: MinimalKubeClient(p, sandbox), "unsupported", f"client {tag}")
        ok = kdir / "insecure-false.yaml"
        ok.write_text(base.replace(cluster_anchor, cluster_anchor + "    insecure-skip-tls-verify: false\n"), encoding="utf-8")
        expect_eq(_parse_simple_kubeconfig(ok)["server"], "https://127.0.0.1:6443", "explicit false is harmless")
        doc = parse_yaml_subset(base)
        doc["users"][1]["user"]["as"] = "system:admin"
        kj = kdir / "as.json"
        kj.write_text(json.dumps(doc), encoding="utf-8")
        _expect_gate_error(lambda: _parse_simple_kubeconfig(kj), "unsupported user field 'as'", "JSON as")

    probes["p1_11"] = probe_kubeconfig_unsupported_fields
    run_unit("r3_p1_11_kubeconfig_rejects_identity_changing_fields", probe_kubeconfig_unsupported_fields)

    def probe_json_duplicate_keys() -> None:
        good = json.dumps(parse_yaml_subset(_KUBECONFIG_MULTI_YAML))
        top = kdir / "dup-top.json"
        top.write_text('{"current-context": "decoy@decoy", ' + good[1:], encoding="utf-8")
        _expect_gate_error(lambda: _parse_simple_kubeconfig(top), "duplicate JSON key 'current-context'", "top dup")
        nested = kdir / "dup-nested.json"
        nested.write_text(good.replace('"token": "decoy-token"', '"token": "a", "token": "decoy-token"'), encoding="utf-8")
        _expect_gate_error(lambda: _parse_simple_kubeconfig(nested), "duplicate JSON key 'token'", "nested dup")
        _expect_gate_error(lambda: parse_strict_json_object('{"items": [], "items": [1]}', "crictl"), "duplicate", "crictl dup")
        _expect_gate_error(lambda: parse_strict_json_single_object('[{"a": {"b": 1, "b": 2}}]', "inspect"), "duplicate", "list dup")
        expect_eq(parse_strict_json_object('{"a": {"b": 1}}', "ok"), {"a": {"b": 1}}, "no dup ok")

    probes["p1_12"] = probe_json_duplicate_keys
    run_unit("r3_p1_12_json_duplicate_keys_rejected", probe_json_duplicate_keys)

    # ---- P2: scoped stats foreign data; exec diagnostic names the container --
    def probe_p2_stats_and_exec_diag() -> None:
        def ent(cid: str, name: str) -> dict[str, Any]:
            return {
                "attributes": {"id": cid, "metadata": {"name": name}},
                "cpu": {"timestamp": "1", "usageCoreNanoSeconds": {"value": "1"}},
                "memory": {"timestamp": "1", "workingSetBytes": {"value": "1"}},
            }

        validate_crictl_stats_json(json.dumps({"stats": [ent("ctr-1", "app")]}), target, "ctr-1")
        _expect_gate_error(
            lambda: validate_crictl_stats_json(json.dumps({"stats": [ent("ctr-1", "app"), ent("ctr-x", "x")]}), target, "ctr-1"),
            "leaked foreign container",
            "stats foreign",
        )
        cfg, _ = make_hermetic_cfg("r3-exec-diag")
        conf = sandbox.path / f"r3-crictl-{secrets.token_hex(3)}.yaml"
        ep = f"{UNIX_PREFIX}{cri_sock_path}"
        conf.write_text(render_crictl_config(ep, 5.0), encoding="utf-8")
        reg = ProcessRegistry(SignalGuard())
        res = reg.run(
            _crictl_argv(str(fake_crictl_path), str(conf), ep, "exec", "ctr-rk-test-001", "sh", "-c", "x; exit 42"),
            env=cfg.env_override,
        )
        expect_eq(res.returncode, 1, "fake v1.34.0 exec non-zero CLI exit")
        expect(
            "execing command in container ctr-rk-test-001: command terminated with exit code 42" in res.stderr,
            f"fake exec diagnostic names the container ID (exec.go:261): {res.stderr!r}",
        )

    probes["p2"] = probe_p2_stats_and_exec_diag
    run_unit("r3_p2_stats_scope_and_exec_diag_container_id", probe_p2_stats_and_exec_diag)

    # ---- Harness mutants: each re-introduces one R2 defect -----------------
    harness_mutants: list[tuple[str, str, list[tuple[Any, str, Any]]]] = [
        ("H01_inspect_int_only_created_at", "p1_01", [(mod, "_parse_created_at", _parse_int_timestamp)]),
        ("H02_crictl_without_config", "p1_02", [(mod, "_crictl_argv", _mutant_crictl_argv_no_config)]),
        ("H03_publish_then_recheck_signal", "p1_03", [(mod, "publish_final_report", _mutant_publish_post_commit_recheck)]),
        ("H04_reap_leader_before_group_signal", "p1_04", [(mod, "_leader_exit_status", _mutant_reaping_exit_status)]),
        ("H05_no_mount_id_check", "p1_05", [(mod, "_verify_same_mount", lambda *_a: None)]),
        ("H06_rmdir_without_nlink_proof", "p1_06", [(mod, "_verify_dir_unlinked", lambda *_a: None)]),
        ("H07_exec_by_path", "p1_07", [(ProcessRegistry, "_exec_target", lambda _self, _argv: (None, ()))]),
        ("H08_adopt_by_labels_only", "p1_08", [(mod, "_pending_pod_matches", _mutant_labels_only_match)]),
        ("H09a_settle_on_first_empty_list", "p1_09a", [(mod, "_pending_absence_settled", lambda *_a: True)]),
        ("H09b_lenient_pod_list", "p1_09b", [(mod, "_validate_pod_list", _mutant_lenient_pod_list)]),
        ("H10_generic_404_is_proof", "p1_10", [(mod, "is_pod_deletion_proven", _mutant_old_deletion_proof)]),
        ("H11_ignore_unsupported_kubeconfig_fields", "p1_11", [(mod, "_reject_unsupported_kubeconfig_fields", lambda *_a: None)]),
        ("H12_json_last_duplicate_wins", "p1_12", [(mod, "_json_pairs_no_dups", dict)]),
    ]

    def run_harness_mutants() -> None:
        for m_name, probe_key, patches in harness_mutants:
            _expect_mutant_not_stale(m_name, probe_key, patches, probes)
            mt0 = time.monotonic()
            applied: list[_Patch] = []
            observed = ""
            try:
                for tgt, attr, val in patches:
                    pt = _Patch(tgt, attr, val)
                    pt.__enter__()
                    applied.append(pt)
                probes[probe_key]()
            except Exception as exc:  # GateError/OSError: the probe caught the mutant
                observed = f"{type(exc).__name__}: {exc}"
            finally:
                for pt in reversed(applied):
                    pt.__exit__(None, None, None)
            killed = bool(observed)
            mutation_results.append(
                {
                    "name": m_name,
                    "killed": killed,
                    "expected_substr": f"probe {probe_key} fails",
                    "observed_error": observed[:240],
                    "duration_s": round(time.monotonic() - mt0, 4),
                }
            )
            expect(killed, f"harness mutant {m_name} SURVIVED (probe {probe_key} still passed)")

    run_unit("r3_harness_mutants_all_killed", run_harness_mutants)


# ---------------------------------------------------------------------------
# Astra R3 regression probes + harness mutants (R4 hardening)
# ---------------------------------------------------------------------------


def _mutant_r3_publish_unblocked(
    report_path: Path | None, build: Any, guard: SignalGuard, *, io: Any = None, max_attempts: int = 4
) -> tuple[int, dict[str, Any]]:
    """R3 behavior: the LAST cancellation check precedes the destination check
    and `os.replace`, with no kernel-level signal block."""
    rio = io if io is not None else ReportIO()
    rc, report = 1, {}
    for _ in range(max_attempts):
        sig = guard.cancelled_signal
        rc, report = build(sig)
        if report_path is None:
            return rc, report
        pfd, name = _open_report_parent(report_path)
        try:
            tmp, _ = _stage_report_tmp(pfd, name, report, rio)
            if guard.cancelled_signal != sig:
                _unlink_quiet(rio, tmp, pfd)
                continue
            _check_report_dest(pfd, name, report_path)
            rio.replace(tmp, name, pfd)
            rio.fsync_dir(pfd)
            return rc, report
        finally:
            os.close(pfd)
    return rc, report


def _mutant_r3_blind_unlink(
    io: ReportIO, pfd: int, name: str, committed_id: tuple[int, int], fail_report: dict[str, Any]
) -> dict[str, Any]:
    """R3 behavior: after a failed dir `fsync`, unlink the destination BY NAME
    (no identity check, no FAIL replacement) and never surface a failure."""
    removed = _unlink_quiet(io, name, pfd)
    return {
        "attempted": True,
        "retracted": True,
        "method": "unlinked",
        "durable": False,
        "on_disk": "removed" if removed else "unknown",
        "error": None,
    }


def _mutant_r3_terminate_pgid(
    self: ProcessRegistry,
    pgid: int,
    proc: subprocess.Popen[Any] | None = None,
    *,
    grace_s: float = 3.0,
    require_graceful: bool = False,
    reap: bool = True,
) -> bool:
    """R3 behavior: no ownership check before signalling; always reaps."""
    del reap
    escalated = False
    self._signal_group(pgid, signal.SIGTERM)
    if not self._wait_gone(pgid, proc, grace_s):
        escalated = True
        self._signal_group(pgid, signal.SIGKILL)
        self._wait_gone(pgid, proc, self._kill_wait_s)
    if not self._group_gone(pgid, proc):
        if pgid not in self.leaked_pgids:
            self.leaked_pgids.append(pgid)
        return False
    self._release(pgid, proc)
    return not (require_graceful and escalated)


def _mutant_r3_uid_only_create(doc: Any, namespace: str, name: str, run_label: str) -> str:
    """R3 behavior: ANY 2xx with a non-empty UID retires the pending entry."""
    meta = doc.get("metadata") if isinstance(doc, dict) else None
    uid = meta.get("uid") if isinstance(meta, dict) else None
    expect(isinstance(uid, str) and bool(uid), f"created pod {namespace}/{name} missing metadata.uid")
    return str(uid)


def _mutant_r3_pod_list(code: int, doc: Any, context: str) -> list[dict[str, Any]]:
    """R3 behavior: `continue` tokens and `{"metadata": {}}` items accepted."""
    expect(code == 200, f"{context}: HTTP {code}")
    expect(isinstance(doc, dict), f"{context}: response is not a JSON object")
    expect(doc.get("kind") == "PodList", f"{context}: kind {doc.get('kind')!r} is not 'PodList'")
    items = doc.get("items")
    expect(isinstance(items, list), f"{context}: 'items' is not a list")
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        expect(
            isinstance(item, dict) and isinstance(item.get("metadata"), dict),
            f"{context}: items[{idx}] is not a pod object with metadata",
        )
        out.append(item)
    return out


def _mutant_r3_deletion_proof(code: int, doc: Any, uid: str, *_a: Any) -> bool:
    """R3 behavior: any `Status` NotFound/404 (even route-level, no details) and
    any `Pod` with another UID (any name/namespace) count as proof."""
    if not isinstance(doc, dict):
        return False
    if code == 404:
        return (
            doc.get("kind") == "Status"
            and doc.get("reason") == "NotFound"
            and type(doc.get("code")) is int
            and doc.get("code") == 404
        )
    if code == 200 and doc.get("kind") == "Pod":
        meta = doc.get("metadata")
        other = meta.get("uid") if isinstance(meta, dict) else None
        return isinstance(other, str) and bool(other.strip()) and other != uid
    return False


def _mutant_r3_paired_creds(cfg: dict[str, str], workdir: PinnedWorkDir) -> tuple[str, str] | None:
    """R3 behavior: only data+data or file+file pairings load a client cert;
    any mixed pairing is silently dropped."""
    if "client-certificate-data" in cfg and "client-key-data" in cfg:
        return (
            _materialize_inline_credential(workdir, "kc-cert", cfg["client-certificate-data"]),
            _materialize_inline_credential(workdir, "kc-key", cfg["client-key-data"]),
        )
    if "client-certificate" in cfg and "client-key" in cfg:
        return cfg["client-certificate"], cfg["client-key"]
    return None


_R3_RFC3339_FULL_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$"
)
_R3_RFC3339_NANO_LINE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})) (.*)$"
)


class _R4PublishIO(ReportIO):
    """Fault injector for the final-commit section and publication recovery."""

    def __init__(
        self,
        *,
        fail_fsync_dir: bool = False,
        fail_write_verdict: str | None = None,
        fail_unlink_name: str | None = None,
        on_fsync_dir: Any = None,
        fail_fsync_dir_count: int | None = None,
        on_replace: Any = None,
        on_unlink: Any = None,
    ) -> None:
        self.fail_fsync_dir = fail_fsync_dir
        self.fail_write_verdict = fail_write_verdict
        self.fail_unlink_name = fail_unlink_name
        self.on_fsync_dir = on_fsync_dir
        # Fail only the first N directory fsyncs (None: governed by fail_fsync_dir).
        self.fail_fsync_dir_count = fail_fsync_dir_count
        # Hooks run BEFORE the syscall: on_replace(call_index), on_unlink(name).
        self.on_replace = on_replace
        self.on_unlink = on_unlink
        self.pass_written = False
        self.replace_masks: list[set[int]] = []
        self.fsync_dir_calls = 0

    def write(self, fd: int, data: memoryview) -> int:
        blob = bytes(data)
        if b'"verdict": "PASS"' in blob:
            self.pass_written = True
        if self.fail_write_verdict and f'"verdict": "{self.fail_write_verdict}"'.encode() in blob:
            raise OSError(errno.EROFS, "Read-only file system (injected)")
        return os.write(fd, data)

    def replace(self, src: str, dst: str, dir_fd: int) -> None:
        self.replace_masks.append(set(signal.pthread_sigmask(signal.SIG_BLOCK, [])))
        if self.on_replace is not None:
            self.on_replace(len(self.replace_masks))
        os.replace(src, dst, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)

    def fsync_dir(self, dir_fd: int) -> None:
        self.fsync_dir_calls += 1
        if self.on_fsync_dir is not None:
            hook, self.on_fsync_dir = self.on_fsync_dir, None
            hook(dir_fd)
        if self.fail_fsync_dir_count is not None:
            if self.fsync_dir_calls <= self.fail_fsync_dir_count:
                raise OSError(errno.EIO, "Input/output error (injected)")
        elif self.fail_fsync_dir:
            raise OSError(errno.EIO, "Input/output error (injected)")
        os.fsync(dir_fd)

    def unlink(self, name: str, dir_fd: int) -> None:
        if self.on_unlink is not None:
            self.on_unlink(name)
        if self.fail_unlink_name is not None and name == self.fail_unlink_name:
            raise OSError(errno.EROFS, "Read-only file system (injected)")
        os.unlink(name, dir_fd=dir_fd)


def _r4_build(sig: int | None) -> tuple[int, dict[str, Any]]:
    if sig is None:
        return 0, {"verdict": "PASS", "exit_code": 0, "counts_for_gate": True, "cancelled_signal": None}
    rc = exit_code_for_signal(sig)
    return rc, {"verdict": "INTERRUPTED", "exit_code": rc, "counts_for_gate": False, "cancelled_signal": sig}


def _run_harness_mutant_table(
    probes: dict[str, Any],
    table: list[tuple[str, str, list[tuple[Any, str, Any]]]],
    mutation_results: list[dict[str, Any]],
) -> None:
    """Apply each mutant's patches, run its probe, and require the probe to FAIL."""
    for m_name, probe_key, patches in table:
        _expect_mutant_not_stale(m_name, probe_key, patches, probes)
        mt0 = time.monotonic()
        applied: list[_Patch] = []
        observed = ""
        try:
            for tgt, attr, val in patches:
                pt = _Patch(tgt, attr, val)
                pt.__enter__()
                applied.append(pt)
            probes[probe_key]()
        except Exception as exc:  # GateError/OSError: the probe caught the mutant
            observed = f"{type(exc).__name__}: {exc}"
        finally:
            for pt in reversed(applied):
                pt.__exit__(None, None, None)
        killed = bool(observed)
        mutation_results.append(
            {
                "name": m_name,
                "killed": killed,
                "expected_substr": f"probe {probe_key} fails",
                "observed_error": observed[:240],
                "duration_s": round(time.monotonic() - mt0, 4),
            }
        )
        expect(killed, f"harness mutant {m_name} SURVIVED (probe {probe_key} still passed)")


def _register_r4_tests(
    run_unit: Any,
    sandbox: PinnedWorkDir,
    mutation_results: list[dict[str, Any]],
) -> None:
    """Regression tests for the 9 Astra R3 P1 blockers (+1 P2), each paired with
    a HARNESS mutant that re-introduces the R3 defect through a seam."""
    mod = _this_module()
    ns = "rk-cri-test"
    probes: dict[str, Any] = {}

    def fresh_report(tag: str) -> Path:
        return sandbox.path / f"r4-{tag}-{secrets.token_hex(3)}.json"

    # ---- R3 P1-1: kernel-blocked final commit section ----------------------
    def probe_kernel_blocked_commit() -> None:
        g = SignalGuard()
        g.install()
        g._enter_defer()
        try:
            # (a) SIGTERM lands right before the rename (after the R3 check).
            rep = fresh_report("blk")
            rio = _R4PublishIO()
            real_check = _check_report_dest
            fired: list[int] = []

            def check_then_signal(pfd: int, name: str, report_path: Path) -> None:
                real_check(pfd, name, report_path)
                if rio.pass_written and not fired:
                    fired.append(1)
                    os.kill(os.getpid(), signal.SIGTERM)

            with _Patch(mod, "_check_report_dest", check_then_signal):
                rc, out = publish_final_report(rep, _r4_build, g, io=rio)
            expect(bool(fired), "SIGTERM injected before the rename")
            disk = json.loads(rep.read_text(encoding="utf-8"))
            expect_eq(
                (rc, out["verdict"], disk["verdict"], disk["exit_code"], disk["counts_for_gate"]),
                (143, "INTERRUPTED", "INTERRUPTED", 143, False),
                "pre-rename SIGTERM must yield INTERRUPTED (never PASS/exit 0)",
            )
            expect(
                bool(rio.replace_masks)
                and all({signal.SIGTERM, signal.SIGINT} <= m for m in rio.replace_masks),
                f"os.replace ran with SIGINT/SIGTERM kernel-blocked: {rio.replace_masks}",
            )
            leftovers = [n for n in os.listdir(sandbox.path) if n.startswith(f".{rep.name}.tmp.")]
            expect_eq(leftovers, [], "discarded PASS temp unlinked")
            # (b) Signal during the commit itself: absorbed, exit == committed.
            g2 = SignalGuard()
            g2.install()
            g2._enter_defer()
            try:
                rep2 = fresh_report("absorb")
                rio2 = _R4PublishIO(on_fsync_dir=lambda _fd: os.kill(os.getpid(), signal.SIGTERM))
                rc2, _ = publish_final_report(rep2, _r4_build, g2, io=rio2)
                disk2 = json.loads(rep2.read_text(encoding="utf-8"))
                expect_eq((rc2, disk2["verdict"], disk2["exit_code"]), (0, "PASS", 0), "post-commit signal absorbed")
                expect_eq(g2.cancelled_signal, None, "absorbed signal consumed while blocked")
            finally:
                g2._exit_defer(reraise=False)
                g2.uninstall()
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])
            expect(
                signal.SIGTERM not in mask and signal.SIGINT not in mask,
                f"signal mask restored after publication: {mask}",
            )
        finally:
            g._exit_defer(reraise=False)
            g.uninstall()

    probes["r3_p1_1"] = probe_kernel_blocked_commit
    run_unit("r4_p1_1_signal_blocked_final_commit", probe_kernel_blocked_commit)

    # ---- R3 P1-2: publication recovery via the pinned parent FD ------------
    def probe_publication_recovery() -> None:
        g = SignalGuard()

        def run_capture(rep: Path, rio: ReportIO) -> tuple[int, dict[str, Any], str, str]:
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc, out = publish_final_report(rep, _r4_build, g, io=rio)
            return rc, out, out_buf.getvalue(), err_buf.getvalue()

        # (a) dir fsync fails AND FAIL replacement AND unlink fail (EROFS).
        rep_b = fresh_report("rec-b")
        rio_b = _R4PublishIO(fail_fsync_dir=True, fail_write_verdict="FAIL", fail_unlink_name=rep_b.name)
        rc_b, out_b, so_b, se_b = run_capture(rep_b, rio_b)
        rec_b = out_b.get("publication_recovery") or {}
        expect(rc_b != 0, f"unretractable publication exits non-zero (rc={rc_b})")
        expect_eq((out_b["verdict"], out_b["counts_for_gate"]), ("FAIL", False), "returned verdict demoted")
        expect(
            rec_b.get("retracted") is False and "Read-only file system" in str(rec_b.get("error")),
            f"structured publication_recovery retracted=false with error: {rec_b}",
        )
        for label, text in (("stdout", so_b), ("stderr", se_b)):
            lines = [json.loads(ln) for ln in text.splitlines() if ln.startswith("{")]
            expect(
                any(
                    d.get("event") == "publication_recovery"
                    and d.get("publication_recovery", {}).get("retracted") is False
                    and d.get("exit_code") == rc_b
                    for d in lines
                ),
                f"publication_recovery surfaced on {label}: {text!r}",
            )
        leftovers = [n for n in os.listdir(sandbox.path) if n.startswith(f".{rep_b.name}.tmp.")]
        expect_eq(leftovers, [], "no temp entries leaked by recovery")
        # (b) dir fsync fails; FAIL replacement succeeds but the RECOVERY dir
        # fsync also fails (Astra R4 P1-6): durability is uncertain, so the
        # record is NOT retracted and the event is surfaced on BOTH streams.
        rep_a = fresh_report("rec-a")
        rc_a, out_a, so_a, se_a = run_capture(rep_a, _R4PublishIO(fail_fsync_dir=True))
        expect(rep_a.exists(), "retraction replaced (did not merely unlink) the committed PASS")
        disk_a = json.loads(rep_a.read_text(encoding="utf-8"))
        rec_a = out_a.get("publication_recovery") or {}
        expect_eq(
            (
                rc_a, out_a["verdict"], out_a["counts_for_gate"], rec_a.get("retracted"),
                rec_a.get("durable"), rec_a.get("uncertain_durability"), rec_a.get("method"),
            ),
            (1, "FAIL", False, False, False, True, "replaced-with-fail"),
            "un-fsynced FAIL replacement is recorded as uncertain durability, never retracted",
        )
        expect(
            "directory fsync after retraction" in str(rec_a.get("error")),
            f"recovery fsync error recorded: {rec_a}",
        )
        expect_eq((disk_a["verdict"], disk_a["counts_for_gate"]), ("FAIL", False), "disk shows FAIL")
        for label, text in (("stdout", so_a), ("stderr", se_a)):
            events = [json.loads(ln) for ln in text.splitlines() if ln.startswith("{")]
            expect(
                any(
                    d.get("event") == "publication_recovery"
                    and d.get("publication_recovery", {}).get("uncertain_durability") is True
                    and d.get("publication_recovery", {}).get("retracted") is False
                    and d.get("exit_code") == rc_a
                    for d in events
                ),
                f"uncertain recovery durability surfaced on {label}: {text!r}",
            )
        # (b2) Only the COMMIT dir fsync fails; the recovery fsync succeeds:
        # retracted + durable, and nothing is escalated.
        rep_a2 = fresh_report("rec-a2")
        rc_a2, out_a2, so_a2, se_a2 = run_capture(rep_a2, _R4PublishIO(fail_fsync_dir_count=1))
        rec_a2 = out_a2.get("publication_recovery") or {}
        expect_eq(
            (rc_a2, rec_a2.get("retracted"), rec_a2.get("durable"), rec_a2.get("uncertain_durability"),
             rec_a2.get("method"), so_a2, se_a2),
            (1, True, True, False, "replaced-with-fail", "", ""),
            "durably retracted failure is not escalated",
        )
        # (c) Destination swapped after commit: the foreign file is untouched.
        rep_c = fresh_report("rec-c")

        def swap(dir_fd: int) -> None:
            fd = os.open(f".{rep_c.name}.foreign", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dir_fd)
            os.write(fd, b"FOREIGN")
            os.close(fd)
            os.replace(f".{rep_c.name}.foreign", rep_c.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)

        rc_c, out_c, _so_c, se_c = run_capture(rep_c, _R4PublishIO(fail_fsync_dir=True, on_fsync_dir=swap))
        expect_eq(rep_c.read_bytes(), b"FOREIGN", "foreign destination never replaced/unlinked")
        rec_c = out_c.get("publication_recovery") or {}
        expect(
            rc_c != 0 and rec_c.get("retracted") is False and "no longer the committed" in str(rec_c.get("error")),
            f"identity mismatch reported, not retracted: {rec_c}",
        )
        expect("publication_recovery" in se_c, "identity-mismatch recovery surfaced on stderr")

    probes["r3_p1_2"] = probe_publication_recovery
    run_unit("r4_p1_2_publication_recovery_pinned_fd", probe_publication_recovery)

    # ---- R3 P1-3: timeout cleanup never signals a released PGID ------------
    def probe_timeout_drain_pgid() -> None:
        reg = ProcessRegistry(SignalGuard())
        seen: list[tuple[int, int, bool, bool]] = []

        def spy_killpg(pgid: int, sig: int) -> None:
            owned = pgid in reg.owned_pgids()
            reaped = _leader_is_reaped(pgid)
            seen.append((pgid, sig, owned, reaped))
            if owned and not reaped:
                os.killpg(pgid, sig)  # never signal a group we no longer pin

        reg.killpg = spy_killpg
        real_drain = _drain_pipes
        calls: list[int] = []

        def drain_fails_after_kill(proc: Any, ob: bytearray, eb: bytearray, deadline: float) -> bool:
            calls.append(1)
            if len(calls) >= 2:
                raise OSError(errno.EIO, "pipe drain failed (injected)")
            return real_drain(proc, ob, eb, deadline)

        raised = False
        with _Patch(mod, "_drain_pipes", drain_fails_after_kill):
            try:
                reg.run([sys.executable, "-c", "import time; time.sleep(30)"], timeout_s=0.3)
            except OSError:
                raised = True
        expect(raised and len(calls) >= 2, "post-timeout drain failure propagated")
        expect(bool(seen), "timeout path signalled the group")
        expect(
            all(owned and not reaped for _p, _s, owned, reaped in seen),
            f"a group signal was sent to a released/reaped PGID: {seen}",
        )
        pgid = seen[0][0]
        expect(_leader_is_reaped(pgid), "leader reaped exactly once, last")
        expect_eq(reg.owned_pgids(), [], "registry empty")
        seen.clear()
        expect(reg.terminate_pgid(pgid) is True, "released PGID terminate is a no-op")
        expect_eq(seen, [], "no signal sent to a released PGID")

    probes["r3_p1_3"] = probe_timeout_drain_pgid
    run_unit("r4_p1_3_timeout_drain_never_signals_released_pgid", probe_timeout_drain_pgid)

    # ---- R3 P1-4: sealed memfd executable ---------------------------------
    def probe_sealed_memfd_exec() -> None:
        d = sandbox.path / f"r4-memfd-{secrets.token_hex(3)}"
        os.mkdir(d, 0o700)
        src = d / "src.sh"
        sha = _write_executable(src, "#!/bin/sh\necho SEALED_ORIGINAL\n")
        staged = stage_verified_binary(
            str(src), d, "tool", expected_sha256=sha, pinned_table={}, allow_unpinned=False
        )
        h = staged.exec_handle
        try:
            expect(h is not None, "exec handle")
            seals = fcntl.fcntl(h.fd, F_GET_SEALS)
            expect_eq(seals & EXEC_SEALS, EXEC_SEALS, "F_GET_SEALS has SEAL|SHRINK|GROW|WRITE")
            expect(os.readlink(h.exec_path()).startswith("/memfd:"), "verified bytes live in an anonymous memfd")
            expect(not (d / "tool").exists(), "no mutable on-disk staged copy")
            size = os.fstat(h.fd).st_size

            def reopen_write() -> None:
                wfd = os.open(h.exec_path(), os.O_WRONLY)
                try:
                    os.write(wfd, b"echo TAMPERED\n")
                finally:
                    os.close(wfd)

            for label, fn in (
                ("pwrite", lambda: os.pwrite(h.fd, b"echo TAMPERED\n", 0)),
                ("reopen-write", reopen_write),
                ("shrink", lambda: os.ftruncate(h.fd, 0)),
                ("grow", lambda: os.ftruncate(h.fd, size + 4096)),
                ("unseal", lambda: fcntl.fcntl(h.fd, F_ADD_SEALS, F_SEAL_FUTURE_WRITE)),
            ):
                rejected = False
                try:
                    fn()
                except PermissionError:
                    rejected = True
                expect(rejected, f"kernel must reject {label} on the sealed executable")
            rehash = hashlib.sha256(Path(h.exec_path()).read_bytes()).hexdigest()
            expect_eq(rehash, sha, "sealed bytes unchanged")
            reg = ProcessRegistry(SignalGuard())
            reg.register_exec(h)
            res = reg.run([staged.staged_path], timeout_s=10.0)
            expect_eq(res.stdout.strip(), "SEALED_ORIGINAL", "spawn executes the sealed memfd")
            # An UNSEALED memfd handle fails closed before any spawn.
            ufd = os.memfd_create("unsealed", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            try:
                os.write(ufd, b"#!/bin/sh\n")
                uh = ExecHandle(str(d / "u"), ufd, _exec_identity(os.fstat(ufd)), "0" * 64)
                _expect_gate_error(uh.verify, "not kernel-sealed", "unsealed memfd")
            finally:
                os.close(ufd)
        finally:
            if h is not None:
                h.close()

    probes["r3_p1_4"] = probe_sealed_memfd_exec
    run_unit("r4_p1_4_sealed_memfd_executable", probe_sealed_memfd_exec)

    # ---- R3 P1-5 .. P1-8: pod create / reconcile / deletion proof ----------
    def spec_for(name: str, run: str) -> dict[str, Any]:
        return {"metadata": {"name": name, "namespace": ns, "labels": {GATE_LABEL: GATE_ID, GATE_RUN_LABEL: run}}}

    def try_create(api: _FakeKubeApi, led: CleanupLedger, name: str, run: str) -> BaseException | None:
        try:
            create_gate_test_pod(api, led, SignalGuard(), namespace=ns, name=name, run_label=run,
                                 pod_spec=spec_for(name, run), timeout_s=1.0, poll_s=0.01)
        except (GateError, OSError) as exc:
            return exc
        return None

    def probe_create_response_validated() -> None:
        def meta_set(key: str, val: Any) -> Any:
            def fn(d: dict[str, Any]) -> dict[str, Any]:
                d["metadata"][key] = val
                return d
            return fn

        def label_set(key: str, val: Any) -> Any:
            def fn(d: dict[str, Any]) -> dict[str, Any]:
                if val is None:
                    d["metadata"]["labels"].pop(key, None)
                else:
                    d["metadata"]["labels"][key] = val
                return d
            return fn

        def other_pod(d: dict[str, Any]) -> dict[str, Any]:
            d["metadata"].update(name="someone-else", uid="uid-foreign")
            return d

        for tag, mutate in (
            ("other-pod", other_pod),
            ("other-name", meta_set("name", "someone-else")),
            ("other-namespace", meta_set("namespace", "kube-system")),
            ("uid-int", meta_set("uid", 12345)),
            ("uid-empty", meta_set("uid", "")),
            ("no-run-label", label_set(GATE_RUN_LABEL, None)),
            ("wrong-run-label", label_set(GATE_RUN_LABEL, "run-other")),
            ("no-gate-label", label_set(GATE_LABEL, None)),
            ("kind-status", lambda d: dict(d, kind="Status")),
        ):
            api = _FakeKubeApi()
            api.post_response = mutate
            led = CleanupLedger()
            exc = try_create(api, led, "real", "run-r5")
            expect(isinstance(exc, GateError) and "create response" in str(exc), f"{tag}: mismatched 201 rejected: {exc}")
            expect_eq((led.pods, led.pending_pods), ([], [(ns, "real", "run-r5")]), f"{tag}: pending entry kept")
            removed, errs = teardown_gate_test_pods(api, led, timeout_s=1.0, verify_timeout_s=0.3, poll_s=0.01, settle_s=0.05)
            expect_eq((len(removed), errs), (1, []), f"{tag}: real pod reconciled and deleted")
            expect((ns, "real") not in api.pods, f"{tag}: real pod not orphaned")
        led_ok = CleanupLedger()
        expect(try_create(_FakeKubeApi(), led_ok, "ok", "run-ok") is None, "valid 201 accepted")
        expect_eq((len(led_ok.pods), led_ok.pending_pods), (1, []), "valid 201 retires the pending entry")

    probes["r3_p1_5"] = probe_create_response_validated
    run_unit("r4_p1_5_create_response_validated_before_retire", probe_create_response_validated)

    def probe_ambiguous_post_not_certified() -> None:
        # (a) POST ambiguous long before teardown; pod commits on the 3rd list.
        api = _FakeKubeApi()
        api.defer_commit_lists = 3
        led = CleanupLedger()
        expect(isinstance(try_create(api, led, "late2", "run-late2"), OSError), "ambiguous POST")
        time.sleep(0.35)  # a settle window measured from the POST has elapsed
        removed, errs = teardown_gate_test_pods(api, led, timeout_s=1.0, verify_timeout_s=0.3, poll_s=0.02, settle_s=0.3)
        expect_eq((len(removed), errs), (1, []), "late-materializing pod caught and deleted")
        expect((ns, "late2") not in api.pods and led.pending_pods == [], "late pod deleted")
        # (b) Ambiguous POST that never shows up: absence is NOT certified.
        for tag, setup in (
            ("transport", lambda a: setattr(a, "defer_commit_lists", 10**9)),
            ("http-504", lambda a: setattr(a, "post_reject", (504, {"kind": "Status", "code": 504, "reason": "Timeout"}))),
            ("http-500", lambda a: setattr(a, "post_reject", (500, {"kind": "Status", "code": 500, "reason": "InternalError"}))),
        ):
            api_b = _FakeKubeApi()
            setup(api_b)
            led_b = CleanupLedger()
            expect(try_create(api_b, led_b, "ghost", "run-ghost") is not None, f"{tag}: create failed")
            removed_b, errs_b = teardown_gate_test_pods(api_b, led_b, timeout_s=1.0, verify_timeout_s=0.1, poll_s=0.02, settle_s=0.05)
            expect(
                removed_b == []
                and any("unresolved_pods" in e and "definitive" in e for e in errs_b)
                and led_b.pending_pods == [(ns, "ghost", "run-ghost")],
                f"{tag}: ambiguous create must stay unresolved: {errs_b}",
            )
        # (c) A definitive 409 AlreadyExists Status may settle cleanly.
        api_c = _FakeKubeApi()
        api_c.post_reject = (409, {"kind": "Status", "status": "Failure", "reason": "AlreadyExists", "code": 409})
        led_c = CleanupLedger()
        expect(try_create(api_c, led_c, "dup", "run-dup") is not None, "409 create failed")
        removed_c, errs_c = teardown_gate_test_pods(api_c, led_c, timeout_s=1.0, verify_timeout_s=0.1, poll_s=0.02, settle_s=0.05)
        expect_eq((removed_c, errs_c, led_c.pending_pods), ([], [], []), "definitive 409 settles cleanly")

    probes["r3_p1_6"] = probe_ambiguous_post_not_certified
    run_unit("r4_p1_6_ambiguous_post_never_certified_absent", probe_ambiguous_post_not_certified)

    def probe_incomplete_list_rejected() -> None:
        for tag, override in (
            ("continue-token", (200, {"kind": "PodList", "metadata": {"continue": "eyJ2IjoibWV0YSJ9"}, "items": []})),
            ("remaining-items", (200, {"kind": "PodList", "metadata": {"remainingItemCount": 3}, "items": []})),
            ("list-meta-not-object", (200, {"kind": "PodList", "metadata": ["x"], "items": []})),
            ("item-empty-metadata", (200, {"kind": "PodList", "items": [{"metadata": {}}]})),
            ("item-no-uid", (200, {"kind": "PodList", "items": [{"metadata": {"name": "a", "namespace": ns}}]})),
            ("item-name-int", (200, {"kind": "PodList", "items": [{"metadata": {"name": 7, "namespace": ns, "uid": "u"}}]})),
            ("item-blank-namespace", (200, {"kind": "PodList", "items": [{"metadata": {"name": "a", "namespace": " ", "uid": "u"}}]})),
        ):
            api = _FakeKubeApi()
            api.list_override = override
            led = CleanupLedger()
            led.record_pending_pod(ns, "amb", "run-amb")
            led.set_post_outcome(ns, "amb", "run-amb", POST_OUTCOME_REJECTED)
            removed, errs = teardown_gate_test_pods(api, led, timeout_s=1.0, verify_timeout_s=0.1, poll_s=0.02, settle_s=0.02)
            expect(
                removed == [] and any("unresolved_pods" in e for e in errs) and led.pending_pods == [(ns, "amb", "run-amb")],
                f"{tag}: incomplete/malformed list is not evidence of absence: {errs}",
            )
        api_ok = _FakeKubeApi()
        api_ok.list_override = (200, {"kind": "PodList", "metadata": {"continue": "", "resourceVersion": "9"}, "items": []})
        led_ok = CleanupLedger()
        led_ok.record_pending_pod(ns, "amb", "run-amb")
        led_ok.set_post_outcome(ns, "amb", "run-amb", POST_OUTCOME_REJECTED)
        removed_ok, errs_ok = teardown_gate_test_pods(api_ok, led_ok, timeout_s=1.0, verify_timeout_s=0.2, poll_s=0.02, settle_s=0.02)
        expect_eq((removed_ok, errs_ok, led_ok.pending_pods), ([], [], []), "complete empty list settles")

    probes["r3_p1_7"] = probe_incomplete_list_rejected
    run_unit("r4_p1_7_incomplete_or_malformed_list_rejected", probe_incomplete_list_rejected)

    def probe_route_404_not_proof() -> None:
        route_404 = {
            "kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
            "message": "the server could not find the requested resource", "reason": "NotFound", "code": 404,
        }
        nf_other = dict(_FakeKubeApi.not_found("other-pod")[1])
        nf_kind = dict(_FakeKubeApi.not_found("p8")[1], details={"name": "p8", "kind": "configmaps"})
        nf_group = dict(_FakeKubeApi.not_found("p8")[1], details={"name": "p8", "kind": "pods", "group": "example.io"})
        foreign_ns = {"kind": "Pod", "metadata": {"name": "p8", "namespace": "other-ns", "uid": "uid-x"}}
        foreign_name = {"kind": "Pod", "metadata": {"name": "p8-x", "namespace": ns, "uid": "uid-x"}}
        for tag, override in (
            ("route-404", (404, route_404)),
            ("other-object-404", (404, nf_other)),
            ("other-kind-404", (404, nf_kind)),
            ("other-group-404", (404, nf_group)),
            ("foreign-namespace-200", (200, foreign_ns)),
            ("foreign-name-200", (200, foreign_name)),
        ):
            api = _FakeKubeApi()
            uid = api.add(ns, "p8", {})
            api.get_override = override
            led = CleanupLedger()
            led.record_pod(ns, "p8", uid)
            removed, errs = teardown_gate_test_pods(api, led, timeout_s=1.0, verify_timeout_s=0.1, poll_s=0.02)
            expect(removed == [] and any("deletion not proven" in e for e in errs), f"{tag}: not deletion proof: {errs}")
        expect(is_pod_deletion_proven(*_FakeKubeApi.not_found("p8"), "u1", "p8", ns), "object-level NotFound is proof")
        repl = {"kind": "Pod", "metadata": {"name": "p8", "namespace": ns, "uid": "u2"}}
        expect(is_pod_deletion_proven(200, repl, "u1", "p8", ns), "replacement pod with new UID is proof")
        api_ok = _FakeKubeApi()
        uid_ok = api_ok.add(ns, "p8", {})
        led_ok = CleanupLedger()
        led_ok.record_pod(ns, "p8", uid_ok)
        removed_ok, errs_ok = teardown_gate_test_pods(api_ok, led_ok, timeout_s=1.0, verify_timeout_s=0.2, poll_s=0.02)
        expect_eq((len(removed_ok), errs_ok), (1, []), "real deletion proven by object-level NotFound")

    probes["r3_p1_8"] = probe_route_404_not_proof
    run_unit("r4_p1_8_route_level_404_not_deletion_proof", probe_route_404_not_proof)

    # ---- R3 P1-9: client cert/key resolved independently ------------------
    kdir = sandbox.path / f"r4-kube-{secrets.token_hex(3)}"
    os.mkdir(kdir, 0o700)
    cert_pem = b"-----BEGIN CERTIFICATE-----\nR4CERT\n-----END CERTIFICATE-----\n"
    key_pem = b"-----BEGIN PRIVATE KEY-----\nR4KEY\n-----END PRIVATE KEY-----\n"
    (kdir / "client.crt").write_bytes(cert_pem)
    (kdir / "client.key").write_bytes(key_pem)
    cert_b64 = base64.b64encode(cert_pem).decode("ascii")
    key_b64 = base64.b64encode(key_pem).decode("ascii")

    def kubeconfig(tag: str, user_lines: list[str]) -> Path:
        body = "\n".join(
            [
                "apiVersion: v1",
                "kind: Config",
                "clusters:",
                "- cluster:",
                "    server: https://127.0.0.1:6443",
                "  name: c",
                "contexts:",
                "- context:",
                "    cluster: c",
                "    user: u",
                "  name: ctx",
                "current-context: ctx",
                "users:",
                "- name: u",
                "  user:",
                *[f"    {ln}" for ln in user_lines],
                "",
            ]
        )
        path = kdir / f"{tag}.yaml"
        path.write_text(body, encoding="utf-8")
        return path

    def probe_mixed_client_credentials() -> None:
        calls: list[tuple[bytes, bytes]] = []

        def spy_load_cert_chain(_self: Any, certfile: Any, keyfile: Any = None, password: Any = None) -> None:
            calls.append((Path(certfile).read_bytes(), Path(keyfile).read_bytes() if keyfile else b""))

        good = (
            ("inline-cert+file-key", [f"client-certificate-data: {cert_b64}", "client-key: client.key"]),
            ("file-cert+inline-key", ["client-certificate: client.crt", f"client-key-data: {key_b64}"]),
            ("inline+inline", [f"client-certificate-data: {cert_b64}", f"client-key-data: {key_b64}"]),
            ("file+file", ["client-certificate: client.crt", "client-key: client.key"]),
        )
        bad = (
            ("cert-data-only", [f"client-certificate-data: {cert_b64}"], "certificate without a key"),
            ("cert-file-only", ["client-certificate: client.crt"], "certificate without a key"),
            ("key-file-only", ["client-key: client.key"], "key without a certificate"),
            ("key-data-only", [f"client-key-data: {key_b64}", "token: t"], "key without a certificate"),
            ("cert-both", [f"client-certificate-data: {cert_b64}", "client-certificate: client.crt",
                           "client-key: client.key"], "ambiguous client certificate"),
            ("key-both", ["client-certificate: client.crt", f"client-key-data: {key_b64}",
                          "client-key: client.key"], "ambiguous client key"),
        )
        with _Patch(ssl.SSLContext, "load_cert_chain", spy_load_cert_chain):
            for tag, lines in good:
                calls.clear()
                MinimalKubeClient(kubeconfig(tag, lines), sandbox)
                expect_eq(calls, [(cert_pem, key_pem)], f"{tag}: client cert+key loaded exactly once")
            for tag, lines, substr in bad:
                calls.clear()
                path = kubeconfig(tag, lines)
                _expect_gate_error(lambda p=path: _parse_simple_kubeconfig(p), substr, f"{tag} (parse)")
                _expect_gate_error(lambda p=path: MinimalKubeClient(p, sandbox), substr, f"{tag} (client)")
                expect_eq(calls, [], f"{tag}: no credentials loaded")
            calls.clear()
            MinimalKubeClient(kubeconfig("token-only", ["token: t"]), sandbox)
            expect_eq(calls, [], "token-only user loads no client cert")

    probes["r3_p1_9"] = probe_mixed_client_credentials
    run_unit("r4_p1_9_mixed_inline_file_client_credentials", probe_mixed_client_credentials)

    # ---- R3 P2: RFC3339 offset hours/minutes bounds ------------------------
    def probe_rfc3339_offset_bounds() -> None:
        target = ExpectedPod(name="p", namespace=ns, uid="11111111-2222-3333-4444-555555555555", container_name="app")

        def inspect_doc(created: Any) -> str:
            return json.dumps(
                {
                    "status": {
                        "id": "ctr-1",
                        "metadata": {"name": "app"},
                        "state": "CONTAINER_RUNNING",
                        "createdAt": created,
                        "labels": {LABEL_POD_UID: target.uid, LABEL_MANAGED: "true"},
                    },
                    "info": {"sandboxID": "sb-1"},
                }
            )

        for bad in (
            "2026-01-01T00:00:00+00:60",
            "2026-01-01T00:00:00.5-00:60",
            "2026-01-01T00:00:00+24:00",
            "2026-01-01T00:00:00-99:00",
        ):
            _expect_gate_error(
                lambda b=bad: validate_crictl_inspect_json(inspect_doc(b), target, "ctr-1", "sb-1"),
                "invalid createdAt",
                f"inspect createdAt {bad}",
            )
            _expect_gate_error(lambda b=bad: _check_ts_stream([f"{b} line"], ["line"], "logs"), "line 0", f"logs {bad}")
            rejected = False
            try:
                _parse_rfc3339_ns(bad)
            except ValueError:
                rejected = True
            expect(rejected, f"_parse_rfc3339_ns rejects {bad}")
        for good in ("2026-01-01T00:00:00+23:59", "2026-01-01T05:30:00+05:30", "2026-01-01T00:00:00-00:00"):
            validate_crictl_inspect_json(inspect_doc(good), target, "ctr-1", "sb-1")
            _check_ts_stream([f"{good} line"], ["line"], "logs")

    probes["r3_p2"] = probe_rfc3339_offset_bounds
    run_unit("r4_p2_rfc3339_offset_minutes_bounded", probe_rfc3339_offset_bounds)

    # ---- Harness mutants: each re-introduces one R3 defect -----------------
    table: list[tuple[str, str, list[tuple[Any, str, Any]]]] = [
        ("R4H01_last_signal_check_before_rename", "r3_p1_1", [(mod, "publish_final_report", _mutant_r3_publish_unblocked)]),
        ("R4H02_blind_unlink_no_recovery", "r3_p1_2", [(mod, "_retract_committed_report", _mutant_r3_blind_unlink)]),
        ("R4H03_signal_released_pgid", "r3_p1_3", [(ProcessRegistry, "terminate_pgid", _mutant_r3_terminate_pgid)]),
        ("R4H04_unsealed_staged_bytes", "r3_p1_4", [
            (mod, "_apply_exec_seals", lambda _fd: None),
            (mod, "_check_exec_seals", lambda _fd, _label: None),
        ]),
        ("R4H05_retire_on_any_uid", "r3_p1_5", [(mod, "_validate_created_pod", _mutant_r3_uid_only_create)]),
        ("R4H06a_settle_clock_from_post", "r3_p1_6", [
            (mod, "_pending_settle_origin", lambda led, entry, start: led.pending_since.get(entry, start)),
        ]),
        ("R4H06b_ambiguous_post_certified_absent", "r3_p1_6", [
            (CleanupLedger, "post_outcome_definitive", lambda _self, _entry: True),
        ]),
        ("R4H07_incomplete_list_is_absence", "r3_p1_7", [(mod, "_validate_pod_list", _mutant_r3_pod_list)]),
        ("R4H08_route_404_is_proof", "r3_p1_8", [(mod, "is_pod_deletion_proven", _mutant_r3_deletion_proof)]),
        ("R4H09_drop_mixed_credentials", "r3_p1_9", [
            (mod, "_resolve_client_cert_pair", _mutant_r3_paired_creds),
            (mod, "_check_client_credential_shape", lambda *_a: None),
        ]),
        ("R4H10_offset_minutes_unchecked", "r3_p2", [
            (mod, "RFC3339_FULL_RE", _R3_RFC3339_FULL_RE),
            (mod, "RFC3339_NANO_LINE_RE", _R3_RFC3339_NANO_LINE_RE),
            (mod, "_check_rfc3339_offset", lambda *_a: None),
        ]),
    ]
    run_unit(
        "r4_harness_mutants_all_killed",
        lambda: _run_harness_mutant_table(probes, table, mutation_results),
    )


# ---------------------------------------------------------------------------
# Astra R4 regression probes + harness mutants (R5 hardening)
# ---------------------------------------------------------------------------


def _mutant_r4_note_create_response(
    self: CleanupLedger, namespace: str, name: str, run_label: str, uid: str
) -> None:
    """R4 behavior: a validated 2xx retires the pending run-label entry at
    once, so a contradicting first GET leaves only the (wrong) claimed UID."""
    self.record_pod(namespace, name, uid)
    self.retire_pending_pod(namespace, name, run_label)


def _mutant_r4_lenient_failure_status(code: int, doc: Any) -> bool:
    """R4 behavior: `status` is never required (create path defaulted a
    missing one to "Failure"; the 404 path never looked at it)."""
    return (
        isinstance(doc, dict)
        and doc.get("kind") == "Status"
        and type(doc.get("code")) is int
        and doc.get("code") == code
    )


def _mutant_r4_release(self: ProcessRegistry, pgid: int, proc: subprocess.Popen[Any] | None) -> None:
    """R4 behavior: reap, store returncode and unregister with cancellation
    live, so a signal right after `waitpid` strands a reaped PGID as owned."""
    if proc is not None:
        _reap_leader(proc)
    self._procs.pop(pgid, None)
    if pgid in self.leaked_pgids:
        self.leaked_pgids.remove(pgid)
    if pgid not in self.stopped_pgids:
        self.stopped_pgids.append(pgid)


_R5_REAL_RETRACT = _retract_committed_report


def _mutant_r4_retract_before_fsync(
    io: ReportIO, pfd: int, name: str, committed_id: tuple[int, int], fail_report: dict[str, Any]
) -> dict[str, Any]:
    """R4 behavior: `retracted=True` is recorded before the recovery
    directory `fsync` is known to have succeeded."""
    rec = _R5_REAL_RETRACT(io, pfd, name, committed_id, fail_report)
    if rec.get("uncertain_durability"):
        rec.update(retracted=True, durable=False, uncertain_durability=False)
    return rec


def _mutant_r4_cli_emit_unguarded(stream: Any, text: str) -> None:
    """R4 behavior: plain `print` (EPIPE escapes and changes the exit status)."""
    stream.write(text)
    stream.flush()


def _mutant_r4_direct_seal_constants(fcntl_mod: Any) -> dict[str, int]:
    """R4 behavior: bare `fcntl.F_SEAL_*` attribute access (AttributeError on
    Python builds that do not export them)."""
    return {name: int(getattr(fcntl_mod, name)) for name in _MEMFD_SEAL_ABI}


_R5_CLI_CHILD = r"""
import importlib.util, json, os, signal, sys
sys.dont_write_bytecode = True  # never leave __pycache__ beside the harness
path, cfg = sys.argv[1], json.loads(sys.argv[2])
spec = importlib.util.spec_from_file_location("rk_test_crictl_cli_child", path)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
mod._CLI_RESTORE_SIGNAL_HANDLERS = cfg["restore"]
mod._cli_emit = getattr(mod, cfg["emit"])
PASS = {"verdict": "PASS", "exit_code": 0, "counts_for_gate": True,
        "fatal_error": None, "summary": {"passed": 1, "total": 1}}

def committed_pass(report_path, build, guard, *, io=None, max_attempts=4):
    return 0, dict(PASS)

mod.publish_final_report = committed_pass
real_run_live = mod.run_live

def run_live_then_signal(c, **kw):
    out = real_run_live(c, **kw)
    # Post-commit, pre-exit: run_live returned; main has not printed/exited.
    os.kill(os.getpid(), signal.SIGTERM)
    os.kill(os.getpid(), signal.SIGINT)
    return out

mod.run_live = run_live_then_signal
raise SystemExit(mod.main(cfg["argv"]))
"""

_R5_SEAL_CHILD = r"""
import fcntl, importlib.util, os, sys
sys.dont_write_bytecode = True  # never leave __pycache__ beside the harness
hidden = [a for a in dir(fcntl) if a.startswith("F_SEAL_") or a in ("F_ADD_SEALS", "F_GET_SEALS")]
for a in hidden:
    delattr(fcntl, a)
spec = importlib.util.spec_from_file_location("rk_test_crictl_seal_child", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
fd = mod._memfd_create_exec("rk-seal-probe")
os.write(fd, b"#!/bin/sh\n")
mod._apply_exec_seals(fd)
mod._check_exec_seals(fd, "seal-probe")
seals = fcntl.fcntl(fd, mod.F_GET_SEALS)
for fn in (lambda: os.pwrite(fd, b"x", 0), lambda: os.ftruncate(fd, 0),
           lambda: fcntl.fcntl(fd, mod.F_ADD_SEALS, mod.F_SEAL_FUTURE_WRITE)):
    try:
        fn()
        print("NOT-REJECTED")
    except PermissionError:
        pass
print("SEALED", seals & mod.EXEC_SEALS, "HIDDEN", len(hidden))
"""


def _r5_child_python_argv() -> list[str]:
    """Re-exec this interpreter with the SAME optimization/bytecode flags."""
    argv = [sys.executable]
    argv += ["-O"] * int(sys.flags.optimize)
    if sys.dont_write_bytecode:
        argv.append("-B")
    return argv + ["-I"]


def _register_r5_tests(
    run_unit: Any,
    sandbox: PinnedWorkDir,
    mutation_results: list[dict[str, Any]],
) -> None:
    """Regression tests for the 8 Astra R4 P1 blockers, each paired with a
    HARNESS mutant that re-introduces the R4 defect through a seam."""
    mod = _this_module()
    ns = "rk-cri-test"
    probes: dict[str, Any] = {}

    def labels_for(run: str) -> dict[str, str]:
        return {GATE_LABEL: GATE_ID, GATE_RUN_LABEL: run}

    def fresh_report(tag: str) -> Path:
        return sandbox.path / f"r5-{tag}-{secrets.token_hex(3)}.json"

    def try_create(api: _FakeKubeApi, led: CleanupLedger, name: str, run: str) -> BaseException | None:
        spec = {"metadata": {"name": name, "namespace": ns, "labels": labels_for(run)}}
        try:
            create_gate_test_pod(api, led, SignalGuard(), namespace=ns, name=name, run_label=run,
                                 pod_spec=spec, timeout_s=1.0, poll_s=0.01)
        except (GateError, OSError) as exc:
            return exc
        return None

    def teardown(api: _FakeKubeApi, led: CleanupLedger, **kw: Any) -> tuple[list[str], list[str]]:
        opts = {"timeout_s": 1.0, "verify_timeout_s": 0.2, "poll_s": 0.01, "settle_s": 0.05}
        opts.update(kw)
        return teardown_gate_test_pods(api, led, **opts)

    # ---- R4 P1-1: a contradicted create response is never "removed" -------
    def probe_create_contradicted() -> None:
        # (a) 201 with the right name/ns/labels but a WRONG non-empty UID.
        api = _FakeKubeApi()

        def bogus_uid(d: dict[str, Any]) -> dict[str, Any]:
            d["metadata"]["uid"] = "uid-bogus"
            return d

        api.post_response = bogus_uid
        led = CleanupLedger()
        exc = try_create(api, led, "real", "run-c1")
        expect(isinstance(exc, GateError) and "contradicted" in str(exc), f"first GET contradiction raised: {exc}")
        expect_eq(led.pending_pods, [(ns, "real", "run-c1")], "contradicted run-label entry stays pending")
        expect(all(u != "uid-bogus" for _n, _m, u in led.pods), f"claimed UID dropped from deletion set: {led.pods}")
        real_uid = api.pods[(ns, "real")]["metadata"]["uid"]
        removed, errs = teardown(api, led)
        expect(
            any("unresolved_pods" in e and "contradicted" in e for e in errs),
            f"teardown fails on a contradicted create: {errs}",
        )
        expect(all("uid-bogus" not in r for r in removed), f"bogus UID never reported removed: {removed}")
        expect_eq(removed, [f"{ns}/real:{real_uid}"], "the REAL pod is deleted by its observed UID")
        expect((ns, "real") not in api.pods, "real pod not left running")
        expect_eq(led.pending_pods, [(ns, "real", "run-c1")], "entry preserved as unresolved")
        # (b) Contradiction first seen at teardown (no GET ran after the 201).
        api_b = _FakeKubeApi()
        api_b.add(ns, "t2", labels_for("run-c2"))
        led_b = CleanupLedger()
        led_b.record_pending_pod(ns, "t2", "run-c2")
        led_b.note_create_response(ns, "t2", "run-c2", "uid-bogus")
        removed_b, errs_b = teardown(api_b, led_b)
        expect(
            any("contradicted" in e for e in errs_b) and all("uid-bogus" not in r for r in removed_b)
            and (ns, "t2") not in api_b.pods and led_b.pending_pods == [(ns, "t2", "run-c2")],
            f"teardown-time contradiction: removed={removed_b} errs={errs_b}",
        )
        # (c) Reconcile list unavailable: an unconfirmed claimed UID is never
        # "proven deleted" by a different-UID pod (it may be ours).
        api_c = _FakeKubeApi()
        api_c.add(ns, "t3", labels_for("run-c3"))
        api_c.list_override = (500, {"kind": "Status", "status": "Failure", "code": 500})
        led_c = CleanupLedger()
        led_c.record_pending_pod(ns, "t3", "run-c3")
        led_c.note_create_response(ns, "t3", "run-c3", "uid-bogus")
        removed_c, errs_c = teardown(api_c, led_c, verify_timeout_s=0.1)
        expect(
            removed_c == [] and any("deletion not proven" in e for e in errs_c) and (ns, "t3") in api_c.pods,
            f"unconfirmed UID not certified by a replacement: removed={removed_c} errs={errs_c}",
        )
        # (d) A confirmed create still retires cleanly.
        led_ok = CleanupLedger()
        api_ok = _FakeKubeApi()
        expect(try_create(api_ok, led_ok, "ok", "run-ok") is None, "valid create")
        expect_eq((len(led_ok.pods), led_ok.pending_pods), (1, []), "first GET confirmation retires the entry")
        removed_ok, errs_ok = teardown(api_ok, led_ok)
        expect_eq((len(removed_ok), errs_ok), (1, []), "confirmed pod deleted cleanly")

    probes["r4_p1_1"] = probe_create_contradicted
    run_unit("r5_p1_1_contradicted_create_never_reported_removed", probe_create_contradicted)

    # ---- R4 P1-2: a foreign kind in the PodList is never adopted -----------
    def probe_foreign_kind_rejected() -> None:
        for tag, kind, api_version in (("service", "Service", "v1"), ("apps-pod", "Pod", "apps/v1"),
                                        ("configmap", "ConfigMap", None)):
            api = _FakeKubeApi()
            api.add(ns, "p2", labels_for("run-p2"))
            foreign: dict[str, Any] = {
                "kind": kind,
                "metadata": {"name": "p2", "namespace": ns, "uid": "uid-foreign", "labels": labels_for("run-p2")},
            }
            if api_version is not None:
                foreign["apiVersion"] = api_version
            api.list_override = (200, {"kind": "PodList", "apiVersion": "v1", "items": [foreign]})
            led = CleanupLedger()
            led.record_pending_pod(ns, "p2", "run-p2")
            removed, errs = teardown(api, led, verify_timeout_s=0.1)
            expect(
                removed == [] and any("unresolved_pods" in e and "foreign resource" in e for e in errs),
                f"{tag}: foreign list item rejected: removed={removed} errs={errs}",
            )
            expect(all(u != "uid-foreign" for _n, _m, u in led.pods), f"{tag}: foreign UID never adopted")
            expect_eq(led.pending_pods, [(ns, "p2", "run-p2")], f"{tag}: entry stays unresolved")
        # Explicit `kind: Pod` / `apiVersion: v1` items are still accepted.
        api_ok = _FakeKubeApi()
        uid_ok = api_ok.add(ns, "p2", labels_for("run-p2"))
        item = dict(json.loads(json.dumps(api_ok.pods[(ns, "p2")])), apiVersion="v1")
        api_ok.list_override = (200, {"kind": "PodList", "items": [item]})
        led_ok = CleanupLedger()
        led_ok.record_pending_pod(ns, "p2", "run-p2")
        removed_ok, errs_ok = teardown(api_ok, led_ok)
        expect_eq((removed_ok, errs_ok), ([f"{ns}/p2:{uid_ok}"], []), "explicit Pod/v1 item adopted")

    probes["r4_p1_2"] = probe_foreign_kind_rejected
    run_unit("r5_p1_2_foreign_kind_list_item_rejected", probe_foreign_kind_rejected)

    # ---- R4 P1-3: only an affirmative failure Status is evidence -----------
    def probe_create_status_affirmative() -> None:
        for tag, doc in (
            ("kind+code-only", {"kind": "Status", "code": 409}),
            ("status-success", {"kind": "Status", "status": "Success", "reason": "AlreadyExists", "code": 409}),
            ("status-null", {"kind": "Status", "status": None, "reason": "AlreadyExists", "code": 409}),
            ("code-mismatch", {"kind": "Status", "status": "Failure", "reason": "Invalid", "code": 422}),
            ("code-bool", {"kind": "Status", "status": "Failure", "reason": "AlreadyExists", "code": True}),
            ("apiversion-foreign", {"kind": "Status", "apiVersion": "x/v9", "status": "Failure", "code": 409}),
        ):
            expect(not _is_definitive_create_failure(409, doc), f"{tag}: not a definitive create rejection")
            api = _FakeKubeApi()
            api.post_reject = (409, doc)
            led = CleanupLedger()
            expect(try_create(api, led, "dup", "run-dup") is not None, f"{tag}: create failed")
            removed, errs = teardown(api, led)
            expect(
                removed == [] and any("unresolved_pods" in e and "definitive" in e for e in errs)
                and led.pending_pods == [(ns, "dup", "run-dup")],
                f"{tag}: malformed Status never certifies absence: {errs}",
            )
        good = {"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "AlreadyExists", "code": 409}
        expect(_is_definitive_create_failure(409, good), "affirmative 409 failure Status is definitive")

    probes["r4_p1_3a"] = probe_create_status_affirmative
    run_unit("r5_p1_3a_create_rejection_requires_failure_status", probe_create_status_affirmative)

    def probe_404_status_affirmative() -> None:
        base = _FakeKubeApi.not_found("p3")[1]
        no_status = {k: v for k, v in base.items() if k != "status"}
        for tag, doc in (
            ("status-success", dict(base, status="Success")),
            ("status-missing", no_status),
            ("code-bool", dict(base, code=True)),
        ):
            expect(not is_pod_deletion_proven(404, doc, "u1", "p3", ns), f"{tag}: not deletion proof")
            api = _FakeKubeApi()
            uid = api.add(ns, "p3", {})
            api.get_override = (404, doc)
            led = CleanupLedger()
            led.record_pod(ns, "p3", uid)
            removed, errs = teardown(api, led, verify_timeout_s=0.1)
            expect(
                removed == [] and any("deletion not proven" in e for e in errs),
                f"{tag}: 404 without an affirmative failure Status is not proof: {errs}",
            )
        expect(is_pod_deletion_proven(404, base, "u1", "p3", ns), "object-level failure NotFound is proof")

    probes["r4_p1_3b"] = probe_404_status_affirmative
    run_unit("r5_p1_3b_deletion_404_requires_failure_status", probe_404_status_affirmative)

    # ---- R4 P1-4: reap + returncode + unregister are cancellation-atomic ---
    def probe_reap_atomic() -> None:
        g = SignalGuard()
        g.install()
        reg = ProcessRegistry(g)
        proc = reg.spawn([sys.executable, "-c", "pass"])
        fired: list[int] = []
        try:
            deadline = time.monotonic() + 10.0
            while _leader_exit_status(proc.pid) is None:
                expect(time.monotonic() < deadline, "child leader exited")
                time.sleep(0.005)
            real_waitpid = _sys_waitpid

            def waitpid_then_signal(pid: int, options: int) -> tuple[int, int]:
                res = real_waitpid(pid, options)
                fired.append(pid)
                os.kill(os.getpid(), signal.SIGTERM)  # lands right after the kernel reap
                return res

            interrupted = False
            with _Patch(mod, "_sys_waitpid", waitpid_then_signal):
                try:
                    reg.release_pgid(proc.pid, proc)
                except Interrupted:
                    interrupted = True
            expect(bool(fired), "signal injected right after waitpid")
            expect(interrupted, "cancellation is surfaced AFTER the registry update")
            expect_eq(proc.returncode, 0, "returncode stored for the reaped leader")
            expect(proc.pid not in reg.owned_pgids(), f"reaped PGID unregistered: {reg.owned_pgids()}")
            expect(not reg.owns_pgid(proc.pid), "reaped PGID is not owned")
            sent: list[tuple[int, int]] = []
            reg.killpg = lambda pgid, sig: sent.append((pgid, sig))
            expect(reg.terminate_pgid(proc.pid) is True and sent == [], f"no signal to a reaped PGID: {sent}")
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])
            expect(signal.SIGTERM not in mask and signal.SIGINT not in mask, f"mask restored: {mask}")
        finally:
            g.uninstall()
            _close_pipes(proc)
            if proc.returncode is None:
                _reap_leader(proc)

    probes["r4_p1_4"] = probe_reap_atomic
    run_unit("r5_p1_4_reap_and_unregister_cancellation_atomic", probe_reap_atomic)

    # ---- R4 P1-5: publishers of one destination serialize on a flock -------
    def probe_publishers_serialized() -> None:
        def build_b(_sig: int | None) -> tuple[int, dict[str, Any]]:
            return 0, {"verdict": "PASS", "exit_code": 0, "counts_for_gate": True, "publisher": "B"}

        for path_tag in ("replace", "unlink"):
            rep = fresh_report(f"lock-{path_tag}")
            b_out: list[tuple[int, dict[str, Any]]] = []
            b_err: list[BaseException] = []
            window: list[bool] = []

            def run_b() -> None:
                try:
                    b_out.append(publish_final_report(rep, build_b, SignalGuard(), io=ReportIO()))
                except BaseException as exc:  # surfaced via b_err below
                    b_err.append(exc)

            thread = threading.Thread(target=run_b, name=f"r5-publisher-b-{path_tag}")

            def second_publisher_races() -> None:
                # Publisher B tries to publish to the SAME destination between
                # A's recovery identity check and A's recovery mutation.
                thread.start()
                thread.join(timeout=0.5)
                window.append(not thread.is_alive())

            if path_tag == "replace":
                rio = _R4PublishIO(
                    fail_fsync_dir_count=1,
                    on_replace=lambda idx: second_publisher_races() if idx == 2 else None,
                )
            else:
                rio = _R4PublishIO(
                    fail_fsync_dir_count=1,
                    fail_write_verdict="FAIL",
                    on_unlink=lambda nm: second_publisher_races() if nm == rep.name and not window else None,
                )
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc_a, out_a = publish_final_report(rep, _r4_build, SignalGuard(), io=rio)
            thread.join(timeout=30.0)
            expect(bool(window), f"{path_tag}: second publisher raced the recovery mutation")
            expect(window == [False], f"{path_tag}: publisher B was blocked by A's destination lock")
            expect(not thread.is_alive() and b_err == [], f"{path_tag}: publisher B finished cleanly: {b_err}")
            rec_a = out_a.get("publication_recovery") or {}
            want_method = "replaced-with-fail" if path_tag == "replace" else "unlinked"
            expect_eq(
                (rc_a, rec_a.get("retracted"), rec_a.get("durable"), rec_a.get("method")),
                (1, True, True, want_method),
                f"{path_tag}: A retracted only its OWN committed report",
            )
            expect(bool(b_out) and b_out[0][0] == 0, f"{path_tag}: B published PASS: {b_out}")
            disk = json.loads(rep.read_text(encoding="utf-8"))
            expect_eq(
                (disk.get("verdict"), disk.get("publisher")),
                ("PASS", "B"),
                f"{path_tag}: B's report survives A's recovery",
            )
            leftovers = [n for n in os.listdir(sandbox.path) if n.startswith(f".{rep.name}.tmp.")]
            expect_eq(leftovers, [], f"{path_tag}: no temp entries leaked")

    probes["r4_p1_5"] = probe_publishers_serialized
    run_unit("r5_p1_5_publishers_serialized_on_destination_lock", probe_publishers_serialized)

    # ---- R4 P1-6: un-fsynced recovery is surfaced on both streams ----------
    def probe_recovery_fsync_uncertain() -> None:
        g = SignalGuard()
        for tag, rio, uncertain in (
            ("replace", _R4PublishIO(fail_fsync_dir=True), True),
            ("unlink", _R4PublishIO(fail_fsync_dir=True, fail_write_verdict="FAIL"), True),
            ("durable", _R4PublishIO(fail_fsync_dir_count=1), False),
        ):
            rep = fresh_report(f"unc-{tag}")
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc, out = publish_final_report(rep, _r4_build, g, io=rio)
            rec = out.get("publication_recovery") or {}
            expect(rc != 0 and out["verdict"] == "FAIL", f"{tag}: publication failure is non-zero")
            expect_eq(
                (rec.get("retracted"), rec.get("durable"), rec.get("uncertain_durability")),
                (not uncertain, not uncertain, uncertain),
                f"{tag}: retracted only once the recovery fsync succeeded",
            )
            for label, text in (("stdout", out_buf.getvalue()), ("stderr", err_buf.getvalue())):
                events = [json.loads(ln) for ln in text.splitlines() if ln.startswith("{")]
                hit = any(
                    d.get("event") == "publication_recovery"
                    and d.get("publication_recovery", {}).get("uncertain_durability") is True
                    for d in events
                )
                expect(hit == uncertain, f"{tag}: recovery event on {label} iff uncertain: {text!r}")

    probes["r4_p1_6"] = probe_recovery_fsync_uncertain
    run_unit("r5_p1_6_uncertain_recovery_durability_surfaced", probe_recovery_fsync_uncertain)

    # ---- R4 P1-7: post-commit signal / EPIPE never changes the CLI exit ----
    def probe_cli_post_commit_exit() -> None:
        script = str(Path(mod.__file__).resolve())
        work = sandbox.path / f"r5-cli-{secrets.token_hex(3)}"
        os.mkdir(work, 0o700)

        def run_child(close_stdout: bool) -> tuple[int, str, str]:
            cfg = {
                "restore": mod._CLI_RESTORE_SIGNAL_HANDLERS,
                "emit": getattr(mod._cli_emit, "__name__", "_cli_emit"),
                "argv": ["--timeout", "2", "--work-dir", str(work)],
            }
            argv = _r5_child_python_argv() + ["-c", _R5_CLI_CHILD, script, json.dumps(cfg)]
            if not close_stdout:
                res = subprocess.run(argv, capture_output=True, text=True, timeout=60, cwd=str(work))
                return res.returncode, res.stdout, res.stderr
            rfd, wfd = os.pipe()
            os.close(rfd)  # reader gone: any stdout write raises EPIPE
            try:
                res = subprocess.run(argv, stdout=wfd, stderr=subprocess.PIPE, text=True, timeout=60, cwd=str(work))
            finally:
                os.close(wfd)
            return res.returncode, "", res.stderr

        rc, so, se = run_child(False)
        expect_eq(rc, 0, f"SIGTERM+SIGINT after run_live returned must not change exit 0 (stderr={se[-400:]!r})")
        expect("verdict=PASS" in so, f"summary printed after the post-commit signal: {so!r}")
        rc2, _so2, se2 = run_child(True)
        expect_eq(rc2, 0, f"EPIPE on the post-commit summary must not change exit 0 (stderr={se2[-400:]!r})")

    probes["r4_p1_7"] = probe_cli_post_commit_exit
    run_unit("r5_p1_7_cli_post_commit_signal_and_epipe_keep_exit", probe_cli_post_commit_exit)

    # ---- R4 P1-8: memfd seal constants on Python builds lacking them --------
    def probe_seal_constants_portable() -> None:
        abi = dict(_MEMFD_SEAL_ABI)
        expect_eq(_resolve_seal_constants(types.SimpleNamespace()), abi, "no exported constants (py3.12.16)")
        partial = types.SimpleNamespace(**{k: v for k, v in abi.items() if k != "F_SEAL_FUTURE_WRITE"})
        expect_eq(_resolve_seal_constants(partial), abi, "F_SEAL_FUTURE_WRITE missing (py3.12.3)")
        expect_eq(
            {k: v for k, v in _resolve_seal_constants(fcntl).items() if hasattr(fcntl, k)},
            {k: int(getattr(fcntl, k)) for k in abi if hasattr(fcntl, k)},
            "exported constants are used verbatim",
        )
        script = str(Path(mod.__file__).resolve())
        res = subprocess.run(
            _r5_child_python_argv() + ["-c", _R5_SEAL_CHILD, script],
            capture_output=True, text=True, timeout=60,
        )
        expect_eq(res.returncode, 0, f"seal child with hidden fcntl constants (stderr={res.stderr[-400:]!r})")
        words = res.stdout.split()
        expect(
            "NOT-REJECTED" not in words and words[:2] == ["SEALED", str(EXEC_SEALS)],
            f"kernel seals verified without exported fcntl constants: {res.stdout!r}",
        )

    probes["r4_p1_8"] = probe_seal_constants_portable
    run_unit("r5_p1_8_memfd_seal_constants_portable", probe_seal_constants_portable)

    # ---- Harness mutants: each re-introduces one R4 defect -----------------
    table: list[tuple[str, str, list[tuple[Any, str, Any]]]] = [
        ("R5H01_retire_pending_on_create_response", "r4_p1_1",
         [(CleanupLedger, "note_create_response", _mutant_r4_note_create_response)]),
        ("R5H02_list_ignores_item_kind", "r4_p1_2", [(mod, "_check_list_item_kind", lambda *_a: None)]),
        ("R5H03a_create_status_defaulted", "r4_p1_3a", [(mod, "_is_failure_status", _mutant_r4_lenient_failure_status)]),
        ("R5H03b_404_status_unchecked", "r4_p1_3b", [(mod, "_is_failure_status", _mutant_r4_lenient_failure_status)]),
        ("R5H04_reap_without_cancellation_block", "r4_p1_4", [(ProcessRegistry, "_release", _mutant_r4_release)]),
        ("R5H05_no_destination_lock", "r4_p1_5", [(mod, "_report_dest_lock", lambda _pfd, _name: contextlib.nullcontext())]),
        ("R5H06_retracted_before_recovery_fsync", "r4_p1_6", [
            (mod, "_retract_committed_report", _mutant_r4_retract_before_fsync),
            (mod, "_recovery_needs_escalation", lambda rec: rec.get("retracted") is not True),
        ]),
        ("R5H07a_cli_restores_default_handlers", "r4_p1_7", [(mod, "_CLI_RESTORE_SIGNAL_HANDLERS", True)]),
        ("R5H07b_cli_unguarded_epipe", "r4_p1_7", [(mod, "_cli_emit", _mutant_r4_cli_emit_unguarded)]),
        ("R5H08_direct_fcntl_seal_constants", "r4_p1_8", [(mod, "_resolve_seal_constants", _mutant_r4_direct_seal_constants)]),
    ]
    run_unit(
        "r5_harness_mutants_all_killed",
        lambda: _run_harness_mutant_table(probes, table, mutation_results),
    )


def run_self_test(report_json: str | None = None) -> int:
    """Run 100% hermetic unit tests, happy-path E2E run, and the mutation-killing suite."""
    started_at = utc_now_iso()
    t0 = time.monotonic()
    unit_results: list[dict[str, Any]] = []
    mutation_results: list[dict[str, Any]] = []

    sandbox = PinnedWorkDir(prefix="rkct-")
    stream_sock: socket.socket | None = None
    seq_sock: socket.socket | None = None

    try:
        cri_sock_path = str(sandbox.path / "cri.sock")
        native_sock_path = str(sandbox.path / "rt.sock")
        stream_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stream_sock.bind(cri_sock_path)
        stream_sock.listen(8)

        seq_type = getattr(socket, "SOCK_SEQPACKET", socket.SOCK_DGRAM)
        seq_sock = socket.socket(socket.AF_UNIX, seq_type)
        seq_sock.bind(native_sock_path)
        if seq_type == socket.SOCK_SEQPACKET:
            seq_sock.listen(8)

        fake_crictl_path = sandbox.path / "crictl"
        fake_crictl_sha = _write_executable(fake_crictl_path, FAKE_CRICTL_SCRIPT)
        fake_rk_path = sandbox.path / "rustkube"
        _write_executable(fake_rk_path, FAKE_RUSTKUBE_SCRIPT)
        doc_good_path = sandbox.path / "doc_good.rs"
        doc_good_path.write_text(FIXTURE_DOC_SOURCE_GOOD, encoding="utf-8")
        doc_bad_path = sandbox.path / "doc_bad.rs"
        doc_bad_path.write_text(FIXTURE_DOC_SOURCE_BAD, encoding="utf-8")

        def run_unit(name: str, fn: Any) -> None:
            ut0 = time.monotonic()
            try:
                fn()
                unit_results.append(
                    {"name": name, "status": "PASS", "duration_s": round(time.monotonic() - ut0, 4)}
                )
            except BaseException as exc:
                unit_results.append(
                    {
                        "name": name,
                        "status": "FAIL",
                        "detail": str(exc),
                        "duration_s": round(time.monotonic() - ut0, 4),
                    }
                )
                raise

        # ---- Unit Test 1: AST check for zero bare asserts ----
        run_unit("ast_zero_bare_asserts", _self_audit_no_bare_asserts)

        # ---- Unit Test 2: Endpoint & HandlerSpec lexical rules (mirrors endpoint.rs) ----
        def test_endpoint_lexical() -> None:
            ep = parse_cri_endpoint("cri:/run/containerd/containerd.sock")
            expect_eq(ep.socket_path, "/run/containerd/containerd.sock", "socket_path")
            expect_eq(ep.remote_handler, "", "empty remote_handler")
            ep2 = parse_cri_endpoint("cri:/run/c.sock#nvidia")
            expect_eq(ep2.remote_handler, "nvidia", "remote_handler")
            hs_bare = parse_handler_spec("cri:/run/k3s/containerd/containerd.sock")
            expect_eq(hs_bare.handler, "cri:/run/k3s/containerd/containerd.sock", "bare handler")
            hs_named = parse_handler_spec("k3s=cri:/run/k3s/containerd/containerd.sock#runc")
            expect_eq(hs_named.handler, "k3s", "named handler")
            expect_eq(hs_named.endpoint.remote_handler, "runc", "named remote handler")

            bad_eps = [
                "/run/c.sock",
                "cri:",
                "cri:run/c.sock",
                "cri:/run/../etc/c.sock",
                "cri:/run/./c.sock",
                "cri:/run//c.sock",
                "cri:/run/c.sock/",
                "cri:/",
                "cri:/run/c\x00.sock",
                "cri:/run/c\n.sock",
                "cri:/run/c.sock#Bad_Handler",
                "cri:/run/c.sock#",
                "cri:/" + "a" * MAX_SOCKET_PATH,
            ]
            for bad in bad_eps:
                raised = False
                try:
                    parse_cri_endpoint(bad)
                except GateError:
                    raised = True
                expect(raised, f"bad CRI endpoint must be rejected: {bad!r}")

            for bad_hs in ("K3S=cri:/run/c.sock", "k3s=/run/c.sock", "k3s", "-a=cri:/run/c.sock"):
                raised = False
                try:
                    parse_handler_spec(bad_hs)
                except GateError:
                    raised = True
                expect(raised, f"bad HandlerSpec must be rejected: {bad_hs!r}")

        run_unit("endpoint_and_handler_lexical", test_endpoint_lexical)

        # ---- Unit Test 3: Socket filesystem checks (symlink, regular file, SOCK_SEQPACKET) ----
        def test_socket_fs_checks() -> None:
            expect_eq(
                verify_unix_socket_fs(cri_sock_path, require_stream=True),
                "stream",
                "delegated SOCK_STREAM",
            )
            sym_path = str(sandbox.path / "cri-link.sock")
            os.symlink(cri_sock_path, sym_path)
            sym_rejected = False
            try:
                verify_unix_socket_fs(sym_path, require_stream=True)
            except GateError:
                sym_rejected = True
            expect(sym_rejected, "symlinked CRI socket must be rejected")

            reg_path = str(sandbox.path / "not-a-sock")
            Path(reg_path).write_text("hi", encoding="utf-8")
            reg_rejected = False
            try:
                verify_unix_socket_fs(reg_path, require_stream=True)
            except GateError:
                reg_rejected = True
            expect(reg_rejected, "regular file must be rejected as CRI socket")

            if hasattr(socket, "SOCK_SEQPACKET"):
                seq_rejected = False
                try:
                    verify_unix_socket_fs(native_sock_path, require_stream=True)
                except GateError:
                    seq_rejected = True
                expect(seq_rejected, "SOCK_SEQPACKET native socket must be rejected for CRI")

        run_unit("socket_fs_and_seqpacket_checks", test_socket_fs_checks)

        # ---- Unit Test 4: SHA-256 staging, mismatch, unpinned, symlink report refusal ----
        def test_staging_and_report_safety() -> None:
            st_dir = sandbox.path / "stage-test"
            os.mkdir(st_dir, 0o700)
            staged = stage_verified_binary(
                str(fake_crictl_path),
                st_dir,
                "crictl-ok",
                expected_sha256=fake_crictl_sha,
                pinned_table={},
                allow_unpinned=False,
            )
            expect(staged.sha256_verified, "valid SHA-256 pin must verify")
            expect(staged.exec_handle is not None and staged.exec_handle.fd >= 0, "exec FD retained")
            staged.exec_handle.close()

            bad_pin_raised = False
            try:
                stage_verified_binary(
                    str(fake_crictl_path),
                    st_dir,
                    "crictl-bad",
                    expected_sha256="0" * 64,
                    pinned_table={},
                    allow_unpinned=False,
                )
            except GateError:
                bad_pin_raised = True
            expect(bad_pin_raised, "wrong SHA-256 pin must fail")
            expect(
                not (st_dir / "crictl-bad").exists(),
                "failed staged binary must be unlinked",
            )

            unpinned_raised = False
            try:
                stage_verified_binary(
                    str(fake_crictl_path),
                    st_dir,
                    "crictl-unpinned",
                    expected_sha256=None,
                    pinned_table={},
                    allow_unpinned=False,
                )
            except GateError:
                unpinned_raised = True
            expect(unpinned_raised, "unpinned binary must fail when allow_unpinned=False")

            # Report symlink refusal
            real_rep = sandbox.path / "real-rep.json"
            sym_rep = sandbox.path / "sym-rep.json"
            os.symlink(real_rep, sym_rep)
            sym_rep_rejected = False
            try:
                write_report_atomic(sym_rep, {"ok": True})
            except GateError:
                sym_rep_rejected = True
            expect(sym_rep_rejected, "write_report_atomic must refuse symlink target")

            ok_rep = sandbox.path / "atomic-rep.json"
            write_report_atomic(ok_rep, {"ok": True, "gate": GATE_ID})
            expect_eq(json.loads(ok_rep.read_text(encoding="utf-8"))["gate"], GATE_ID, "atomic report")

        run_unit("staging_sha256_and_atomic_report_safety", test_staging_and_report_safety)

        # ---- Unit Test 5: Mountinfo raw-bytes submount detection ----
        def test_mountinfo_submount_guard() -> None:
            fake_mi = sandbox.path / "mountinfo"
            target_dir = sandbox.path / "wd"
            sub_dir = target_dir / "sub"
            fake_mi.write_bytes(
                f"10 1 0:1 / / rw - tmpfs tmpfs rw\n"
                f"11 10 0:2 / {sub_dir} rw - tmpfs tmpfs rw\n".encode("utf-8")
            )
            mounts = read_mount_points_bytes(str(fake_mi))
            expect(path_has_submount(target_dir, mounts), "submount under target_dir must be detected")
            expect(
                not path_has_submount(sandbox.path / "other", mounts),
                "unrelated directory must not trigger submount guard",
            )

        run_unit("mountinfo_submount_guard", test_mountinfo_submount_guard)

        # ---- Unit Test 6: Process-group teardown kills parent AND grandchild ----
        def test_pgid_orphan_cleanup() -> None:
            g = SignalGuard()
            reg = ProcessRegistry(g)
            child_pid_file = sandbox.path / "grandchild.pid"
            proc = reg.spawn(
                [
                    sys.executable,
                    "-c",
                    (
                        "import subprocess, sys, time; "
                        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                        f"open({str(child_pid_file)!r}, 'w').write(str(p.pid)); "
                        "time.sleep(60)"
                    ),
                ]
            )
            dl = time.monotonic() + 5.0
            while time.monotonic() < dl and not child_pid_file.exists():
                time.sleep(0.05)
            expect(child_pid_file.exists(), "grandchild pid file not written")
            gc_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
            errs = reg.terminate_all(grace_s=2.0)
            expect_eq(errs, [], "terminate_all errors")
            # Confirm grandchild is dead.
            gc_alive = True
            try:
                os.kill(gc_pid, 0)
            except ProcessLookupError:
                gc_alive = False
            expect(not gc_alive, f"grandchild pid {gc_pid} survived PGID termination")
            expect(not _pgid_has_live_procs(proc.pid), "PGID still has live procs")

        run_unit("process_group_parent_and_grandchild_cleanup", test_pgid_orphan_cleanup)

        # Helper to construct a fresh hermetic LiveConfig for happy-path & mutations.
        def make_hermetic_cfg(
            tag: str,
            *,
            cri_mutation: str = "",
            rk_mutation: str = "",
            strict: bool = True,
            allow_system_crictl: bool = False,
            crictl_sha256: str | None = fake_crictl_sha,
            runtime_endpoint: str | None = None,
            cri_handler_spec: str | None = None,
            native_socket: str | None = native_sock_path,
            doc_path: Path | None = doc_good_path,
            baseline_sbs: set[str] | None = None,
            baseline_cs: set[str] | None = None,
            cleanup_target_cri: bool = True,
            rep_path: Path | None = None,
            native_target: bool = True,
            ctl_bin: bool = True,
            liveness: Any = None,
        ) -> tuple[LiveConfig, Path]:
            cri_st, nat_st = _build_fixture_states()
            cri_st_file = sandbox.path / f"cri-state-{tag}.json"
            nat_st_file = sandbox.path / f"nat-state-{tag}.json"
            cri_st_file.write_text(json.dumps(cri_st), encoding="utf-8")
            nat_st_file.write_text(json.dumps(nat_st), encoding="utf-8")
            ep = f"{UNIX_PREFIX}{cri_sock_path}" if runtime_endpoint is None else runtime_endpoint
            env = dict(os.environ)
            env["FAKE_CRI_STATE"] = str(cri_st_file)
            env["FAKE_NATIVE_STATE"] = str(nat_st_file)
            env["FAKE_DELEGATED_EP"] = f"{UNIX_PREFIX}{cri_sock_path}"
            env["FAKE_NATIVE_EP"] = f"{UNIX_PREFIX}{native_sock_path}"
            env["FAKE_NATIVE_SOCK"] = native_sock_path
            if cri_mutation:
                env["FAKE_CRICTL_MUTATION"] = cri_mutation
            else:
                env.pop("FAKE_CRICTL_MUTATION", None)
            if rk_mutation:
                env["FAKE_RUSTKUBE_MUTATION"] = rk_mutation
            else:
                env.pop("FAKE_RUSTKUBE_MUTATION", None)

            cfg = LiveConfig(
                runtime_endpoint=ep,
                cri_handler_spec=cri_handler_spec
                if cri_handler_spec is not None
                else f"k3s=cri:{cri_sock_path}#runc",
                native_runtime_socket=native_socket,
                crictl_bin=str(fake_crictl_path),
                crictl_sha256=crictl_sha256,
                allow_system_crictl=allow_system_crictl,
                strict_release_gate=strict,
                rustkube_ctl_bin=str(fake_rk_path) if ctl_bin else None,
                server_single_bin=None,
                kubelet_bin=None,
                pod_name="cri-gate-pod",
                pod_namespace="rk-cri-test",
                pod_uid="11111111-2222-3333-4444-555555555555",
                container_name="app",
                kubelet_container_id="rk-cid-app-001",
                native_pod_name="native-gate-pod" if native_target else None,
                native_pod_namespace="rk-native-test",
                native_pod_uid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" if native_target else None,
                native_container_name="worker",
                expected_log_lines=list(DEFAULT_EXPECTED_LOG_LINES),
                tail_n=2,
                baseline_sandbox_ids=baseline_sbs or {"sb-baseline-stale-000"},
                baseline_container_ids=baseline_cs or {"ctr-baseline-stale-000"},
                cleanup_target_cri=cleanup_target_cri,
                kubeconfig=None,
                runtime_class=None,
                test_image="busybox:1.36",
                doc_source_paths=[doc_path] if doc_path is not None else [],
                report_json=str(rep_path) if rep_path is not None else None,
                work_dir=str(sandbox.path),
                timeout_s=15.0,
                env_override=env,
                is_self_test=True,
                teardown_grace_s=0.3 if liveness is not None else 3.0,
                kill_wait_s=0.2 if liveness is not None else 2.0,
                pgid_liveness_probe=liveness,
            )
            return cfg, cri_st_file

        # ---- Unit Test 7: Full hermetic happy-path E2E + foreign sandbox preservation ----
        def test_hermetic_happy_path_and_foreign_preservation() -> None:
            rep_file = sandbox.path / "happy-report.json"
            cfg, cri_st_file = make_hermetic_cfg("happy", rep_path=rep_file)
            rc, rep = run_live(cfg)
            expect_eq(rc, 0, f"happy-path exit code (fatal={rep.get('fatal_error')})")
            expect_eq(rep["verdict"], "PASS", "happy-path verdict")
            expect_eq(rep["counts_for_gate"], True, "happy-path counts_for_gate")
            expect_eq(rep["summary"]["failed"], 0, "happy-path failed count")
            expect_eq(rep["summary"]["skipped"], 0, "happy-path skipped count")
            expect(rep_file.is_file(), "happy-path report JSON written")
            # Verify test sandbox/container cleaned, while foreign sandbox/container untouched!
            post_st = json.loads(cri_st_file.read_text(encoding="utf-8"))
            sb_ids = [s["id"] for s in post_st["sandboxes"]]
            c_ids = [c["id"] for c in post_st["containers"]]
            expect("sb-rk-test-001" not in sb_ids, "test sandbox must be removed on cleanup")
            expect("ctr-rk-test-001" not in c_ids, "test container must be removed on cleanup")
            expect("sb-foreign-k3s-999" in sb_ids, "foreign sandbox must NEVER be deleted")
            expect("ctr-foreign-k3s-999" in c_ids, "foreign container must NEVER be deleted")

        run_unit(
            "hermetic_happy_path_and_foreign_preservation",
            test_hermetic_happy_path_and_foreign_preservation,
        )

        # ---- Unit Test 8: `--allow-system-crictl` rejected in strict, non-counting in non-strict ----
        def test_allow_system_crictl_policy() -> None:
            cfg_strict, _ = make_hermetic_cfg(
                "strict-sys", strict=True, allow_system_crictl=True, crictl_sha256=None
            )
            rc_s, rep_s = run_live(cfg_strict)
            expect(rc_s != 0, "--allow-system-crictl must fail in strict release-gate mode")
            expect_eq(rep_s["counts_for_gate"], False, "strict-sys counts_for_gate")

            cfg_nonstrict, _ = make_hermetic_cfg(
                "nonstrict-sys", strict=False, allow_system_crictl=True, crictl_sha256=None
            )
            rc_ns, rep_ns = run_live(cfg_nonstrict)
            expect_eq(rc_ns, 0, "non-strict --allow-system-crictl should execute")
            expect_eq(rep_ns["counts_for_gate"], False, "non-strict must NEVER count for gate")
            expect(
                "allow-system-crictl-unpinned" in rep_ns["gate_ineligible_reasons"],
                "gate_ineligible_reasons must record allow-system-crictl-unpinned",
            )

        run_unit("allow_system_crictl_strict_vs_nonstrict", test_allow_system_crictl_policy)

        # ---- Unit Test 9: Native-only refusal (no delegated endpoint, or endpoint == native) ----
        def test_native_only_refusal() -> None:
            cfg_no_ep, _ = make_hermetic_cfg("no-ep", runtime_endpoint="", cri_handler_spec="")
            rc1, rep1 = run_live(cfg_no_ep)
            expect(rc1 != 0, "missing delegated --runtime-endpoint must fail")
            expect_eq(rep1["counts_for_gate"], False, "no-ep counts_for_gate")

            cfg_nat_ep, _ = make_hermetic_cfg(
                "nat-ep",
                runtime_endpoint=f"{UNIX_PREFIX}{native_sock_path}",
                cri_handler_spec="",
            )
            rc2, rep2 = run_live(cfg_nat_ep)
            expect(rc2 != 0, "delegated endpoint pointing to native socket must fail")
            expect_eq(rep2["counts_for_gate"], False, "nat-ep counts_for_gate")

        run_unit("native_only_refusal", test_native_only_refusal)

        # ---- Unit Test 10: `rustkube-ctl` argv[0] symlink dispatch ----
        def test_rustkube_ctl_symlink_dispatch() -> None:
            sym_ctl = sandbox.path / "rustkube-ctl"
            os.symlink(fake_rk_path, sym_ctl)
            cfg_sym, _ = make_hermetic_cfg("ctl-symlink")
            cfg_sym.rustkube_ctl_bin = str(sym_ctl)
            rc_sym, rep_sym = run_live(cfg_sym)
            expect_eq(rc_sym, 0, f"rustkube-ctl symlink run failed: {rep_sym.get('fatal_error')}")
            expect_eq(rep_sym["verdict"], "PASS", "rustkube-ctl symlink verdict")
            expect_eq(rep_sym["counts_for_gate"], True, "rustkube-ctl symlink counts_for_gate")

        run_unit("rustkube_ctl_symlink_dispatch", test_rustkube_ctl_symlink_dispatch)

        # ---- Unit Test 11: Nullable Go JSON slices on baseline/post-cleanup ----
        def test_nullable_json_list_helper() -> None:
            expect_eq(_extract_nullable_list({"items": None}, "items", "t"), [], "null items")
            expect_eq(_extract_nullable_list({}, "items", "t"), [], "omitted items")
            expect_eq(_extract_nullable_list({"items": [1]}, "items", "t"), [1], "nonempty items")
            bad_raised = False
            try:
                _extract_nullable_list({"items": "not-a-list"}, "items", "t")
            except GateError:
                bad_raised = True
            expect(bad_raised, "non-list non-null items must be rejected")

        run_unit("nullable_json_list_helper", test_nullable_json_list_helper)

        # ---- R2 unit tests (Astra R1 blockers) ----
        _register_r2_unit_tests(run_unit, make_hermetic_cfg, sandbox, fake_rk_path)

        # ---- R3 regression tests + harness mutants (Astra R2 blockers) ----
        _register_r3_tests(
            run_unit, make_hermetic_cfg, sandbox, fake_crictl_path, cri_sock_path, mutation_results
        )

        # ---- R4 regression tests + harness mutants (Astra R3 blockers) ----
        _register_r4_tests(run_unit, sandbox, mutation_results)

        # ---- R5 regression tests + harness mutants (Astra R4 blockers) ----
        _register_r5_tests(run_unit, sandbox, mutation_results)

        # ---- Mutation-Killing Suite (targeted mutations) ----
        mutations: list[tuple[str, dict[str, Any], str]] = [
            ("M01_version_empty", {"cri_mutation": "version_empty"}, "empty output"),
            ("M02_version_v1alpha2", {"cri_mutation": "version_v1alpha2"}, "not CRI v1"),
            ("M03_version_nonzero", {"cri_mutation": "version_nonzero"}, "crictl version failed"),
            ("M04_pods_empty", {"cri_mutation": "pods_empty"}, "empty JSON"),
            ("M05_pods_truncated", {"cri_mutation": "pods_truncated"}, "invalid/truncated JSON"),
            ("M06_pods_trailing_garbage", {"cri_mutation": "pods_trailing_garbage"}, "trailing data"),
            ("M07_pods_missing_items", {"cri_mutation": "pods_missing_items"}, "missing top-level 'items'"),
            ("M08_pods_not_ready", {"cri_mutation": "pods_not_ready"}, "SANDBOX_READY"),
            ("M09_pods_uid_mismatch", {"cri_mutation": "pods_uid_mismatch"}, "io.kubernetes.pod.uid"),
            ("M10_pods_missing_managed_label", {"cri_mutation": "pods_missing_managed_label"}, "io.rustkube.managed"),
            ("M11_pods_wrong_namespace_label", {"cri_mutation": "pods_wrong_namespace_label"}, "io.kubernetes.pod.namespace"),
            ("M12_pods_stale_baseline_id", {"cri_mutation": "pods_stale_baseline_id"}, "stale pre-existing sandbox"),
            ("M13_pods_wrong_runtime_handler", {"cri_mutation": "pods_wrong_runtime_handler"}, "runtimeHandler mismatch"),
            ("M14_ps_truncated", {"cri_mutation": "ps_truncated"}, "invalid/truncated JSON"),
            ("M15_ps_wrong_sandbox_id", {"cri_mutation": "ps_wrong_sandbox_id"}, "podSandboxId"),
            ("M16_ps_missing_container_name_label", {"cri_mutation": "ps_missing_container_name_label"}, "io.kubernetes.container.name"),
            ("M17_ps_missing_rk_cid_label", {"cri_mutation": "ps_missing_rk_cid_label"}, "io.rustkube.container-id"),
            ("M18_ps_stale_baseline_id", {"cri_mutation": "ps_stale_baseline_id"}, "stale pre-existing container"),
            ("M19_ps_exited_state", {"cri_mutation": "ps_exited_state"}, "unexpected state"),
            ("M20_ps_pod_leaks_foreign", {"cri_mutation": "ps_pod_leaks_foreign"}, "leaked foreign container"),
            ("M21_logs_missing_stderr_line", {"cri_mutation": "logs_missing_stderr_line"}, "full log payload mismatch (stderr)"),
            ("M21b_logs_stderr_bled_into_stdout", {"cri_mutation": "logs_stderr_bled_into_stdout"}, "bled into stdout"),
            ("M22_logs_ignore_tail", {"cri_mutation": "logs_ignore_tail"}, "tail log mismatch"),
            ("M23_logs_omit_timestamps", {"cri_mutation": "logs_omit_timestamps"}, "missing RFC3339 timestamp"),
            ("M23b_logs_non_monotonic_timestamps", {"cri_mutation": "logs_non_monotonic_timestamps"}, "non-monotonic timestamp"),
            ("M24_exec_merge_stderr_stdout", {"cri_mutation": "exec_merge_stderr_stdout"}, "stderr bled into stdout"),
            ("M25_exec_mask_nonzero_zero", {"cri_mutation": "exec_mask_nonzero_zero"}, "not propagated accurately"),
            ("M26_exec_collapse_nonzero_one", {"cri_mutation": "exec_collapse_nonzero_one"}, "not propagated accurately"),
            ("M27_exec_bogus_succeeds", {"cri_mutation": "exec_bogus_succeeds"}, "nonexistent container"),
            ("M28_native_exposes_cri_facade", {"cri_mutation": "native_exposes_cri_facade"}, "native runtime negative check"),
            ("M29_ctl_help_missing_logs_exec", {"rk_mutation": "ctl_help_missing_logs_exec"}, "missing documented native inspection"),
            ("M30_ctl_pods_ok_false", {"rk_mutation": "ctl_pods_ok_false"}, "rustkube ctl pods JSON 'ok'"),
            ("M31_ctl_exec_mask_nonzero", {"rk_mutation": "ctl_exec_mask_nonzero"}, "not propagated accurately"),
            ("M32_ctl_bad_usage_error", {"rk_mutation": "ctl_bad_usage_error"}, "usage error must exit 2"),
            ("M33_doc_comments_missing_native", {"doc_path": doc_bad_path}, "do not document native command"),
            ("M34_cleanup_leak_container", {"cri_mutation": "cleanup_leak_container"}, "cleanup leak"),
            ("M35_handler_spec_socket_mismatch", {"cri_handler_spec": "k3s=cri:/run/other/containerd.sock#runc"}, "disagrees with --runtime-endpoint"),
            ("M36_exec_diag_wrong_status", {"cri_mutation": "exec_diag_wrong_status"}, "not propagated accurately"),
            ("M37_exec_fail_missing_stderr_payload", {"cri_mutation": "exec_fail_missing_stderr_payload"}, "remote stderr payload"),
            ("M38_exec_fail_missing_stdout_payload", {"cri_mutation": "exec_fail_missing_stdout_payload"}, "stdout payload mismatch"),
            ("M39_images_empty", {"cri_mutation": "images_empty"}, "'images' must be a non-empty list"),
            ("M40_images_missing_target", {"cri_mutation": "images_missing_target"}, "image of target container"),
            ("M41_images_nonzero", {"cri_mutation": "images_nonzero"}, "crictl images -o json failed"),
            ("M42_inspect_wrong_state", {"cri_mutation": "inspect_wrong_state"}, "unexpected status.state"),
            ("M43_inspect_wrong_id", {"cri_mutation": "inspect_wrong_id"}, "status.id mismatch"),
            ("M44_inspect_bogus_succeeds", {"cri_mutation": "inspect_bogus_succeeds"}, "crictl inspect (nonexistent container)"),
            ("M45_stats_empty", {"cri_mutation": "stats_empty"}, "'stats' must be a non-empty list"),
            ("M46_stats_missing_memory", {"cri_mutation": "stats_missing_memory"}, "missing 'memory' sample"),
            ("M47_strict_no_native_socket", {"native_socket": None}, "required probe skipped in strict"),
            ("M48_strict_no_native_target", {"native_target": False}, "required probe skipped in strict"),
            ("M49_strict_no_ctl_bin", {"ctl_bin": False}, "required probe skipped in strict"),
            ("M50_unkillable_process_group", {"liveness": lambda _pgid: True}, "still has live processes"),
            ("M51_inspect_created_at_bogus", {"cri_mutation": "inspect_created_at_bogus"}, "invalid createdAt"),
            ("M52_inspect_created_at_empty", {"cri_mutation": "inspect_created_at_empty"}, "invalid createdAt"),
            ("M53_inspect_created_at_zero_time", {"cri_mutation": "inspect_created_at_zero_time"}, "after the epoch"),
            ("M54_stats_leaks_foreign", {"cri_mutation": "stats_leaks_foreign"}, "leaked foreign container"),
        ]

        for m_name, m_kwargs, expected_substr in mutations:
            mt0 = time.monotonic()
            cfg_m, _ = make_hermetic_cfg(m_name, **m_kwargs)
            rc_m, rep_m = run_live(cfg_m)
            all_err_text = " | ".join(
                [str(rep_m.get("fatal_error") or "")]
                + [str(c.get("detail") or "") for c in rep_m.get("checks", []) if c.get("status") == "FAIL"]
                + list(rep_m.get("cleanup", {}).get("errors", []))
            )
            killed = (
                rc_m != 0
                and rep_m["verdict"] == "FAIL"
                and rep_m["counts_for_gate"] is False
                and expected_substr in all_err_text
            )
            mutation_results.append(
                {
                    "name": m_name,
                    "killed": killed,
                    "expected_substr": expected_substr,
                    "observed_error": all_err_text[:240],
                    "duration_s": round(time.monotonic() - mt0, 4),
                }
            )
            expect(
                killed,
                f"mutation {m_name} SURVIVED (rc={rc_m}, verdict={rep_m['verdict']}, "
                f"expected={expected_substr!r}, got={all_err_text!r})",
            )

    finally:
        if stream_sock is not None:
            try:
                stream_sock.close()
            except OSError:
                pass
        if seq_sock is not None:
            try:
                seq_sock.close()
            except OSError:
                pass
        sandbox.cleanup()

    opt_level = sys.flags.optimize
    summary_report = {
        "schema_version": SCHEMA_VERSION,
        "gate": GATE_ID,
        "mode": "self-test",
        "python_optimize": opt_level,
        "verdict": "PASS",
        "started_at": started_at,
        "finished_at": utc_now_iso(),
        "duration_s": round(time.monotonic() - t0, 4),
        "unit_tests": {
            "total": len(unit_results),
            "passed": sum(1 for r in unit_results if r["status"] == "PASS"),
            "results": unit_results,
        },
        "mutations": {
            "total": len(mutation_results),
            "killed": sum(1 for r in mutation_results if r["killed"]),
            "results": mutation_results,
        },
    }
    if report_json:
        write_report_atomic(Path(report_json), summary_report)

    print(
        f"[test-crictl --self-test -O{opt_level}] PASS: "
        f"{summary_report['unit_tests']['passed']}/{summary_report['unit_tests']['total']} unit tests, "
        f"{summary_report['mutations']['killed']}/{summary_report['mutations']['total']} mutations killed "
        f"({summary_report['duration_s']:.2f}s)"
    )
    return 0


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="test_crictl.py",
        description=(
            "RustKube Phase-3 release-gate harness `test-crictl`: verifies unmodified "
            "`crictl` against the delegated `cri:<socket>` backend, proves native "
            "`rustkube-rt` exposes no CRI facade, and verifies `rustkube ctl` native inspection."
        ),
    )
    p.add_argument(
        "--self-test",
        action="store_true",
        help="Run 100%% hermetic offline self-tests + mutation-killing suite in TMPDIR.",
    )
    p.add_argument(
        "--runtime-endpoint",
        help="Delegated CRI v1 Unix socket URL (e.g. unix:///run/containerd/containerd.sock).",
    )
    p.add_argument(
        "--cri-handler-spec",
        help="Optional RuntimeClass handler spec (`cri:<socket>[#h]` or `<name>=cri:<socket>[#h]`).",
    )
    p.add_argument(
        "--native-runtime-socket",
        help="Native rustkube-rt socket path (e.g. /run/rustkube/rt.sock) for negative CRI-facade & ctl checks.",
    )
    p.add_argument(
        "--crictl-bin",
        help="Path to unmodified upstream `crictl` binary.",
    )
    p.add_argument(
        "--crictl-sha256",
        help="Pinned 64-hex SHA-256 checksum for `--crictl-bin`.",
    )
    p.add_argument(
        "--allow-system-crictl",
        action="store_true",
        help="Allow unpinned/system PATH `crictl` (REJECTED in strict release-gate mode).",
    )
    p.add_argument(
        "--non-strict",
        dest="strict_release_gate",
        action="store_false",
        default=True,
        help="Disable strict release-gate mode (sets counts_for_gate=false).",
    )
    p.add_argument(
        "--server-single-bin",
        help="Optional path to `rustkube-server-single` binary for version/help verification.",
    )
    p.add_argument(
        "--kubelet-bin",
        help="Optional path to kubelet/agent binary for version/help verification.",
    )
    p.add_argument(
        "--rustkube-ctl-bin",
        help="Path to `rustkube` (or `rustkube-ctl`) binary for native-runtime inspection verification.",
    )
    p.add_argument(
        "--check-doc-source",
        action="append",
        default=[],
        help="Rust source file path(s) to verify CLI doc-comments for native `rustkube ctl` inspection.",
    )
    p.add_argument("--pod-name", help="Target RustKube pod name on the delegated CRI socket.")
    p.add_argument("--pod-namespace", default="default", help="Target pod namespace (default: default).")
    p.add_argument("--pod-uid", help="Target RustKube pod UID.")
    p.add_argument("--container-name", default="app", help="Target container name (default: app).")
    p.add_argument("--kubelet-container-id", help="Optional expected `io.rustkube.container-id` value.")
    p.add_argument(
        "--native-pod-name",
        help="Native-runtime pod name for the `rustkube ctl` logs/exec check (required in strict mode).",
    )
    p.add_argument("--native-pod-namespace", default="default", help="Native pod namespace.")
    p.add_argument(
        "--native-pod-uid",
        help="Native-runtime pod UID for the `rustkube ctl` logs/exec check (required in strict mode).",
    )
    p.add_argument("--native-container-name", default="app", help="Native container name.")
    p.add_argument(
        "--expected-log-line",
        action="append",
        dest="expected_log_lines",
        help="Expected container log line (repeatable, exact order).",
    )
    p.add_argument("--tail-n", type=int, default=2, help="Line count for `logs --tail` check (default: 2).")
    p.add_argument(
        "--baseline-sandbox-id",
        action="append",
        default=[],
        help="Pre-existing sandbox ID to reject as stale (repeatable).",
    )
    p.add_argument(
        "--baseline-container-id",
        action="append",
        default=[],
        help="Pre-existing container ID to reject as stale (repeatable).",
    )
    p.add_argument(
        "--cleanup-target-cri",
        action="store_true",
        help="Stop and remove the verified target CRI container & sandbox on exit.",
    )
    p.add_argument(
        "--kubeconfig",
        help="Optional kubeconfig to create a unique test pod via HTTPS API and delete it on exit.",
    )
    p.add_argument(
        "--runtime-class",
        help="RuntimeClassName to assign when creating a test pod via `--kubeconfig`.",
    )
    p.add_argument(
        "--test-image",
        default="busybox:1.36",
        help="Container image for `--kubeconfig` test pod (default: busybox:1.36).",
    )
    p.add_argument("--report-json", help="Write machine-readable JSON verdict report atomically.")
    p.add_argument("--work-dir", help="Base directory for private 0700 workdir (default: $TMPDIR or /var/tmp).")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="Per-command timeout in seconds.")
    return p


# The CLI keeps post-commit signal absorption in effect through process exit
# (seam for the R4 P1-7 mutant, which restores the default handlers instead).
_CLI_RESTORE_SIGNAL_HANDLERS = False


def _cli_emit(stream: Any, text: str) -> None:
    """Best-effort post-commit CLI output: a closed reader (`BrokenPipeError`)
    or closed stream never changes the committed exit status. On EPIPE the
    stream's FD is pointed at `/dev/null` so the interpreter's exit-time
    flush cannot fail (and exit 120) either (Astra R4 P1-7)."""
    try:
        stream.write(text)
        stream.flush()
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(devnull, stream.fileno())
            finally:
                os.close(devnull)
        except (OSError, ValueError, AttributeError, io.UnsupportedOperation):
            pass
    except (OSError, ValueError):
        pass


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return run_self_test(report_json=args.report_json)

    cfg = LiveConfig(
        runtime_endpoint=args.runtime_endpoint,
        cri_handler_spec=args.cri_handler_spec,
        native_runtime_socket=args.native_runtime_socket,
        crictl_bin=args.crictl_bin,
        crictl_sha256=args.crictl_sha256,
        allow_system_crictl=args.allow_system_crictl,
        strict_release_gate=args.strict_release_gate,
        rustkube_ctl_bin=args.rustkube_ctl_bin,
        server_single_bin=args.server_single_bin,
        kubelet_bin=args.kubelet_bin,
        pod_name=args.pod_name,
        pod_namespace=args.pod_namespace,
        pod_uid=args.pod_uid,
        container_name=args.container_name,
        kubelet_container_id=args.kubelet_container_id,
        native_pod_name=args.native_pod_name,
        native_pod_namespace=args.native_pod_namespace,
        native_pod_uid=args.native_pod_uid,
        native_container_name=args.native_container_name,
        expected_log_lines=args.expected_log_lines or list(DEFAULT_EXPECTED_LOG_LINES),
        tail_n=args.tail_n,
        baseline_sandbox_ids=set(args.baseline_sandbox_id),
        baseline_container_ids=set(args.baseline_container_id),
        cleanup_target_cri=args.cleanup_target_cri,
        kubeconfig=args.kubeconfig,
        runtime_class=args.runtime_class,
        test_image=args.test_image,
        doc_source_paths=[Path(p) for p in args.check_doc_source],
        report_json=args.report_json,
        work_dir=args.work_dir,
        timeout_s=args.timeout,
    )
    rc, report = run_live(cfg, restore_signal_handlers=_CLI_RESTORE_SIGNAL_HANDLERS)
    _cli_emit(
        sys.stdout,
        f"[test-crictl] verdict={report['verdict']} "
        f"counts_for_gate={report['counts_for_gate']} "
        f"passed={report['summary']['passed']}/{report['summary']['total']}\n",
    )
    if report["fatal_error"]:
        _cli_emit(sys.stderr, f"ERROR: {report['fatal_error']}\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
