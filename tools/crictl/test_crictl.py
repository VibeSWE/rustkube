#!/usr/bin/env python3
"""RustKube Phase-3 build-graph release-gate harness `test-crictl`.

Verifies unmodified upstream `crictl` (`version`, `pods`, `ps`, `logs`, `exec`)
against a RustKube node running the opt-in delegated `cri:<socket>` backend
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
  - Pinned SHA-256 staging into a private `0700` `(st_dev, st_ino)`-pinned
    run directory (`O_CREAT|O_EXCL|O_NOFOLLOW`) to eliminate TOCTOU races;
    `--allow-system-crictl` is rejected in strict release-gate mode.
  - 100% hermetic `--self-test` mode using fake `crictl` and `rustkube`
    executables in a `TMPDIR` sandbox plus a comprehensive mutation-killing
    suite covering every validation guard and cleanup path.
"""

from __future__ import annotations

import argparse
import ast
import base64
import dataclasses
import datetime
import errno
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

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
RFC3339_NANO_LINE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})) (.*)$"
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

    def _handle(self, signum: int, _frame: Any) -> None:
        self._cancelled_sig = signum
        if self._deferred > 0:
            if self._pending_sig is None:
                self._pending_sig = signum
            return
        raise Interrupted(f"received signal {signum}")

    def defer(self) -> "_SignalDeferCtx":
        return _SignalDeferCtx(self)

    def _enter_defer(self) -> None:
        self._deferred += 1

    def _exit_defer(self) -> None:
        self._deferred = max(0, self._deferred - 1)
        if self._deferred == 0 and self._pending_sig is not None:
            sig = self._pending_sig
            self._pending_sig = None
            raise Interrupted(f"received deferred signal {sig}")


class _SignalDeferCtx:
    def __init__(self, guard: SignalGuard) -> None:
        self._guard = guard

    def __enter__(self) -> None:
        self._guard._enter_defer()

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self._guard._exit_defer()


@dataclasses.dataclass
class CmdResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_s: float


class ProcessRegistry:
    """Tracks owned child process groups and terminates them deterministically."""

    def __init__(self, guard: SignalGuard) -> None:
        self._guard = guard
        self._procs: dict[int, subprocess.Popen[Any]] = {}
        self.stopped_pgids: list[int] = []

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
            proc = subprocess.Popen(
                argv,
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

    def terminate_pgid(
        self,
        pgid: int,
        proc: subprocess.Popen[Any] | None = None,
        *,
        grace_s: float = 3.0,
        require_graceful: bool = False,
    ) -> bool:
        """Stop an entire process group (SIGTERM -> wait -> SIGKILL) and verify gone.
        Returns True if the PGID stopped cleanly (or without forced kill when
        `require_graceful=True`)."""
        escalated = False
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except PermissionError:
            pass

        deadline = time.monotonic() + grace_s
        while time.monotonic() < deadline:
            if proc is not None and proc.poll() is None:
                try:
                    proc.wait(timeout=0.05)
                except subprocess.TimeoutExpired:
                    pass
            if not _pgid_has_live_procs(pgid):
                break
            time.sleep(0.05)

        if _pgid_has_live_procs(pgid):
            escalated = True
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except PermissionError:
                pass
            kill_deadline = time.monotonic() + 2.0
            while time.monotonic() < kill_deadline:
                if proc is not None and proc.poll() is None:
                    try:
                        proc.wait(timeout=0.05)
                    except subprocess.TimeoutExpired:
                        pass
                if not _pgid_has_live_procs(pgid):
                    break
                time.sleep(0.05)

        if proc is not None:
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                pass

        gone = not _pgid_has_live_procs(pgid)
        self._procs.pop(pgid, None)
        if pgid not in self.stopped_pgids:
            self.stopped_pgids.append(pgid)
        if not gone:
            return False
        if require_graceful and escalated:
            return False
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
        """Run a command in its own process group with bounded timeout and PGID cleanup."""
        t0 = time.monotonic()
        proc = self.spawn(argv, env=env, cwd=cwd)
        timed_out = False
        stdout = ""
        stderr = ""
        try:
            stdout, stderr = proc.communicate(timeout=timeout_s)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            self.terminate_pgid(proc.pid, proc, grace_s=1.0)
            try:
                out_rem, err_rem = proc.communicate(timeout=1.0)
                stdout = out_rem or ""
                stderr = err_rem or ""
            except Exception:
                pass
            rc = 124
        except BaseException:
            self.terminate_pgid(proc.pid, proc, grace_s=1.0)
            raise
        finally:
            # Ensure no stray background grandchild in the same session survives.
            if _pgid_has_live_procs(proc.pid):
                self.terminate_pgid(proc.pid, proc, grace_s=1.0)
            else:
                self._procs.pop(proc.pid, None)
        return CmdResult(
            argv=list(argv),
            returncode=rc,
            stdout=stdout,
            stderr=stderr,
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


class PinnedWorkDir:
    """Private `0700` work directory pinned by `(st_dev, st_ino)` for safe removal."""

    def __init__(self, base_dir: str | None = None, prefix: str = "rkc-") -> None:
        raw_base = base_dir or os.environ.get("TMPDIR") or "/var/tmp"
        real_base = os.path.realpath(raw_base)
        base_st = os.lstat(real_base)
        expect(stat.S_ISDIR(base_st.st_mode), f"work base {real_base!r} is not a directory")
        self.base_path = Path(real_base)
        self.base_id = (base_st.st_dev, base_st.st_ino)

        created: Path | None = None
        for _ in range(32):
            candidate = self.base_path / f"{prefix}{secrets.token_hex(4)}"
            try:
                os.mkdir(candidate, 0o700)
                created = candidate
                break
            except FileExistsError:
                continue
        expect(created is not None, f"failed to create unique workdir under {real_base!r}")
        if created is None:
            raise GateError("unreachable: workdir creation failed")
        self.path = created
        fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            st = os.fstat(fd)
        finally:
            os.close(fd)
        self.dir_id = (st.st_dev, st.st_ino)
        self._removed = False

    def verify_pinned(self) -> None:
        base_st = os.lstat(self.base_path)
        expect_eq(
            (base_st.st_dev, base_st.st_ino),
            self.base_id,
            f"work base {self.base_path} identity changed",
        )
        st = os.lstat(self.path)
        expect(not stat.S_ISLNK(st.st_mode), f"workdir {self.path} replaced by symlink")
        expect_eq(
            (st.st_dev, st.st_ino),
            self.dir_id,
            f"workdir {self.path} (st_dev, st_ino) changed since creation",
        )

    def cleanup(self, *, mountinfo_path: str = "/proc/self/mountinfo") -> None:
        if self._removed or not self.path.exists():
            self._removed = True
            return
        self.verify_pinned()
        if Path(mountinfo_path).exists():
            mounts = read_mount_points_bytes(mountinfo_path)
            expect(
                not path_has_submount(self.path, mounts),
                f"refusing to remove workdir {self.path}: active mount point beneath path",
            )
        shutil.rmtree(self.path)
        self._removed = True


@dataclasses.dataclass(frozen=True)
class StagedBinary:
    source_path: str
    staged_path: str
    sha256: str
    sha256_verified: bool
    pin_source: str


def stage_verified_binary(
    src_path: str,
    dst_dir: Path,
    dst_name: str,
    *,
    expected_sha256: str | None,
    pinned_table: dict[str, str],
    allow_unpinned: bool,
) -> StagedBinary:
    """Copy a binary into `dst_dir` (`O_CREAT|O_EXCL|O_NOFOLLOW`, 0700) while
    computing SHA-256 in one pass to eliminate verify-vs-exec TOCTOU races."""
    expect(bool(src_path), "binary path is empty")
    if expected_sha256 is not None:
        norm_expected = expected_sha256.strip().lower()
        expect(
            bool(HEX64_RE.match(norm_expected)),
            f"invalid --crictl-sha256 {expected_sha256!r}: must be 64 lowercase/uppercase hex chars",
        )
    else:
        norm_expected = None

    real_src = os.path.realpath(src_path)
    src_fd = os.open(real_src, os.O_RDONLY)
    dst_path = dst_dir / dst_name
    dst_fd: int | None = None
    hasher = hashlib.sha256()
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
        dst_fd = os.open(
            dst_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o700,
        )
        while True:
            chunk = os.read(src_fd, 65536)
            if not chunk:
                break
            hasher.update(chunk)
            view = memoryview(chunk)
            written = 0
            while written < len(chunk):
                written += os.write(dst_fd, view[written:])
        os.fsync(dst_fd)
    except BaseException:
        if dst_fd is not None:
            try:
                os.close(dst_fd)
            except OSError:
                pass
            dst_fd = None
        try:
            dst_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    finally:
        os.close(src_fd)
        if dst_fd is not None:
            os.close(dst_fd)

    digest = hasher.hexdigest()
    verified = False
    pin_source = "unpinned"
    if norm_expected is not None:
        if digest != norm_expected:
            dst_path.unlink(missing_ok=True)
            raise GateError(
                f"SHA-256 mismatch for {src_path!r}: expected {norm_expected}, got {digest}"
            )
        verified = True
        pin_source = "cli-sha256"
    elif digest in pinned_table:
        verified = True
        pin_source = f"manifest:{pinned_table[digest]}"
    elif not allow_unpinned:
        dst_path.unlink(missing_ok=True)
        raise GateError(
            f"unpinned crictl binary {src_path!r} (sha256={digest}): provide --crictl-sha256 "
            "or a pinned release binary (or --allow-system-crictl with --non-strict)"
        )

    return StagedBinary(
        source_path=real_src,
        staged_path=str(dst_path),
        sha256=digest,
        sha256_verified=verified,
        pin_source=pin_source,
    )


def write_report_atomic(report_path: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON report with 0600 temp file (`O_CREAT|O_EXCL|O_NOFOLLOW`);
    refuses symlink or directory targets."""
    parent = report_path.parent
    expect(parent.is_dir(), f"report parent directory does not exist: {parent}")
    try:
        st = os.lstat(report_path)
    except FileNotFoundError:
        st = None
    if st is not None:
        expect(
            not stat.S_ISLNK(st.st_mode),
            f"refusing to write --report-json to symlink: {report_path}",
        )
        expect(
            stat.S_ISREG(st.st_mode),
            f"refusing to write --report-json to non-regular file: {report_path}",
        )

    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp_path: Path | None = None
    tmp_fd: int | None = None
    for _ in range(32):
        candidate = parent / f".{report_path.name}.tmp.{secrets.token_hex(6)}"
        try:
            tmp_fd = os.open(
                candidate,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
            )
            tmp_path = candidate
            break
        except FileExistsError:
            continue
    expect(tmp_fd is not None and tmp_path is not None, f"failed to stage temp report in {parent}")
    if tmp_fd is None or tmp_path is None:
        raise GateError("unreachable: temp report staging failed")
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(tmp_fd, view[written:])
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = None
        # Re-check destination is still not a symlink immediately before replace.
        try:
            st2 = os.lstat(report_path)
            expect(
                not stat.S_ISLNK(st2.st_mode),
                f"refusing to replace symlink --report-json: {report_path}",
            )
        except FileNotFoundError:
            pass
        os.replace(tmp_path, report_path)
    except BaseException:
        if tmp_fd is not None:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Strict Fail-Closed Parsers & Validators for `crictl` and `rustkube ctl`
# ---------------------------------------------------------------------------


def parse_strict_json_object(raw: str, context: str) -> dict[str, Any]:
    """Decode exactly ONE JSON object, rejecting empty, truncated, or trailing garbage."""
    stripped = raw.strip()
    expect(bool(stripped), f"{context}: empty JSON output")
    decoder = json.JSONDecoder()
    try:
        obj, end_idx = decoder.raw_decode(stripped)
    except json.JSONDecodeError as exc:
        raise GateError(f"{context}: invalid/truncated JSON: {exc}") from exc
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


def _parse_rfc3339_ns(ts: str) -> int:
    """Parse RFC3339/RFC3339Nano timestamp into monotonic integer nanoseconds."""
    if ts.endswith("Z"):
        body = ts[:-1]
        tz_part = "+00:00"
    else:
        tz_part = ts[-6:]
        body = ts[:-6]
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
        cur_ns = _parse_rfc3339_ns(m.group(1))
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
) -> dict[str, Any]:
    """Strictly verify exit-code propagation (0 and exact non-zero) and stdout/stderr separation."""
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

    expect_eq(
        fail_res.returncode,
        expected_fail_code,
        f"{label} (exit {expected_fail_code}): non-zero exit code not propagated accurately "
        f"(got {fail_res.returncode}; wrapper masking or exit-code collapse rejected)",
    )
    fail_stdout_lines = fail_res.stdout.splitlines()
    fail_stderr_lines = fail_res.stderr.splitlines()
    expect(
        fail_err_marker not in fail_res.stdout,
        f"{label} (exit {expected_fail_code}): stderr bled into stdout: {fail_res.stdout!r}",
    )
    expect(
        fail_out_marker not in fail_res.stderr,
        f"{label} (exit {expected_fail_code}): stdout bled into stderr: {fail_res.stderr!r}",
    )
    expect_eq(
        fail_stdout_lines,
        [fail_out_marker],
        f"{label} (exit {expected_fail_code}): stdout payload mismatch",
    )
    expect_eq(
        fail_stderr_lines,
        [fail_err_marker],
        f"{label} (exit {expected_fail_code}): stderr payload mismatch",
    )

    expect_clean_failure(
        bogus_res.returncode,
        f"{label} (nonexistent container)",
        bogus_res.stdout,
        bogus_res.stderr,
    )
    return {
        "zero_exit_ok": True,
        "nonzero_exit_code": fail_res.returncode,
        "stdout_stderr_separated": True,
        "bogus_container_rejected": True,
    }


def validate_native_no_cri_facade(
    crictl_bin: str,
    native_socket_path: str,
    registry: ProcessRegistry,
    *,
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
        [crictl_bin, "--runtime-endpoint", endpoint_url, "version"],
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
        [crictl_bin, "--runtime-endpoint", endpoint_url, "pods", "-o", "json"],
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

        live_native = {
            "executed": True,
            "sandbox_count": len(items),
            "container_count": len(containers),
            "matched_container_id": matched_native_cid,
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


@dataclasses.dataclass
class CleanupLedger:
    """Tracks ONLY resources owned/created by this harness run (never foreign ones)."""

    container_ids: list[str] = dataclasses.field(default_factory=list)
    sandbox_ids: list[str] = dataclasses.field(default_factory=list)
    pods: list[tuple[str, str, str]] = dataclasses.field(default_factory=list)  # (ns, name, uid)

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
            [crictl_bin, "--runtime-endpoint", runtime_endpoint, "stop", cid],
            env=env,
            timeout_s=timeout_s,
        )
        if stop_res.returncode != 0 and "not found" not in stop_res.stderr.lower():
            errors.append(f"crictl stop {cid} failed (rc={stop_res.returncode}): {stop_res.stderr.strip()}")
        rm_res = registry.run(
            [crictl_bin, "--runtime-endpoint", runtime_endpoint, "rm", cid],
            env=env,
            timeout_s=timeout_s,
        )
        if rm_res.returncode != 0 and "not found" not in rm_res.stderr.lower():
            errors.append(f"crictl rm {cid} failed (rc={rm_res.returncode}): {rm_res.stderr.strip()}")
        else:
            removed_containers.append(cid)

    for sid in list(ledger.sandbox_ids):
        stopp_res = registry.run(
            [crictl_bin, "--runtime-endpoint", runtime_endpoint, "stopp", sid],
            env=env,
            timeout_s=timeout_s,
        )
        if stopp_res.returncode != 0 and "not found" not in stopp_res.stderr.lower():
            errors.append(f"crictl stopp {sid} failed (rc={stopp_res.returncode}): {stopp_res.stderr.strip()}")
        rmp_res = registry.run(
            [crictl_bin, "--runtime-endpoint", runtime_endpoint, "rmp", sid],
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
            [crictl_bin, "--runtime-endpoint", runtime_endpoint, "ps", "-a", "-o", "json"],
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
            [crictl_bin, "--runtime-endpoint", runtime_endpoint, "pods", "-o", "json"],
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


def _parse_simple_kubeconfig(path: Path) -> dict[str, str]:
    """Minimal pure-stdlib kubeconfig parser for single-cluster admin.kubeconfig."""
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        doc = json.loads(stripped)
        cluster = doc["clusters"][0]["cluster"]
        user = doc["users"][0]["user"]
        out: dict[str, str] = {"server": str(cluster["server"])}
        for k in (
            "certificate-authority",
            "certificate-authority-data",
        ):
            if k in cluster:
                out[k] = str(cluster[k])
        for k in (
            "client-certificate",
            "client-certificate-data",
            "client-key",
            "client-key-data",
            "token",
        ):
            if k in user:
                out[k] = str(user[k])
        return out

    # Simple key: value line scan for standard RustKube/k8s single-cluster YAML kubeconfig.
    wanted = {
        "server",
        "certificate-authority",
        "certificate-authority-data",
        "client-certificate",
        "client-certificate-data",
        "client-key",
        "client-key-data",
        "token",
    }
    found: dict[str, str] = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        k, v = s.split(":", 1)
        k = k.strip()
        if k in wanted and k not in found:
            val = v.strip().strip('"').strip("'")
            if val:
                found[k] = val
    expect("server" in found, f"kubeconfig {path} missing 'server' URL")
    return found


class MinimalKubeClient:
    """Minimal stdlib HTTPS Kubernetes client for live-mode test pod create/get/delete."""

    def __init__(self, kubeconfig_path: Path, workdir: Path) -> None:
        cfg = _parse_simple_kubeconfig(kubeconfig_path)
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

        if "client-certificate-data" in cfg and "client-key-data" in cfg:
            cert_file = workdir / f"kc-cert-{secrets.token_hex(4)}.pem"
            key_file = workdir / f"kc-key-{secrets.token_hex(4)}.pem"
            fd_c = os.open(cert_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd_c, base64.b64decode(cfg["client-certificate-data"]))
            finally:
                os.close(fd_c)
            fd_k = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd_k, base64.b64decode(cfg["client-key-data"]))
            finally:
                os.close(fd_k)
            ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        elif "client-certificate" in cfg and "client-key" in cfg:
            ctx.load_cert_chain(
                certfile=cfg["client-certificate"], keyfile=cfg["client-key"]
            )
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
    env: dict[str, str] | None,
    timeout_s: float,
) -> tuple[set[str], set[str]]:
    """Snapshot pre-existing sandbox & container IDs before creating a test pod."""
    pods_res = registry.run(
        [crictl_bin, "--runtime-endpoint", runtime_endpoint, "pods", "-o", "json"],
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
        [crictl_bin, "--runtime-endpoint", runtime_endpoint, "ps", "-a", "-o", "json"],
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


def run_live(cfg: LiveConfig) -> tuple[int, dict[str, Any]]:
    """Execute the `test-crictl` release gate and return `(exit_code, report)`."""
    started_at = utc_now_iso()
    t_start = time.monotonic()
    guard = SignalGuard()
    guard.install()
    registry = ProcessRegistry(guard)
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
        "errors": [],
    }

    workdir: PinnedWorkDir | None = None
    staged_crictl: StagedBinary | None = None
    kube_client: MinimalKubeClient | None = None
    cancelled = False
    fatal_error: str | None = None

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

    try:
        workdir = PinnedWorkDir(base_dir=cfg.work_dir, prefix="rkc-")
        cri_stage_dir = workdir.path / "cri-bin"
        ctl_stage_dir = workdir.path / "ctl-bin"
        os.mkdir(cri_stage_dir, 0o700)
        os.mkdir(ctl_stage_dir, 0o700)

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

        # 2. Stage & SHA-256-verify `crictl` binary (zero TOCTOU).
        def check_stage_crictl() -> dict[str, Any]:
            nonlocal staged_crictl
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
            )
            staged_crictl = staged
            crictl_meta["source_path"] = staged.source_path
            crictl_meta["staged_path"] = staged.staged_path
            crictl_meta["sha256"] = staged.sha256
            crictl_meta["sha256_verified"] = staged.sha256_verified
            crictl_meta["pin_source"] = staged.pin_source
            if not staged.sha256_verified:
                gate_ineligible_reasons.append("crictl-sha256-unverified")
            return {
                "sha256": staged.sha256,
                "sha256_verified": staged.sha256_verified,
                "pin_source": staged.pin_source,
            }

        record_check("crictl_binary_pin_and_stage", check_stage_crictl)
        if staged_crictl is None:
            raise GateError("unreachable: crictl binary not staged")
        crictl_exec = staged_crictl.staged_path
        runtime_ep = cfg.runtime_endpoint or ""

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
                    env=cfg.env_override,
                    timeout_s=cfg.timeout_s,
                ),
            )
        else:
            gate_ineligible_reasons.append("native-no-cri-facade-not-exercised")
            checks.append(
                {
                    "name": "native_no_cri_facade",
                    "status": "SKIP",
                    "detail": "--native-runtime-socket not provided",
                    "duration_s": 0.0,
                }
            )

        # 4. `crictl version` check (strict CRI v1).
        def check_version() -> dict[str, str]:
            res = registry.run(
                [crictl_exec, "--runtime-endpoint", runtime_ep, "version"],
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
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
            kube_client = MinimalKubeClient(Path(cfg.kubeconfig), workdir.path)
            b_sb, b_c = _baseline_cri_ids(
                crictl_exec,
                runtime_ep,
                registry,
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
            baseline_sbs.update(b_sb)
            baseline_cs.update(b_c)

            run_suffix = secrets.token_hex(4)
            pod_name = pod_name or f"rk-crictl-gate-{run_suffix}"
            log_script = "; ".join(
                f"printf '%s\\n' '{ln}'{(' >&2' if 'stderr' in ln else '')}"
                for ln in cfg.expected_log_lines
            )
            pod_spec: dict[str, Any] = {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": pod_name,
                    "namespace": pod_ns,
                    "labels": {"rustkube.io/gate": GATE_ID, "rustkube.io/gate-run": run_suffix},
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
                code, created = kube_client.request(
                    "POST", f"/api/v1/namespaces/{pod_ns}/pods", pod_spec, timeout_s=cfg.timeout_s
                )
                expect(
                    code in (200, 201),
                    f"failed to create test pod {pod_ns}/{pod_name}: HTTP {code} {created}",
                )
                uid = str(created.get("metadata", {}).get("uid", ""))
                expect(bool(uid), f"created pod {pod_ns}/{pod_name} missing metadata.uid")
                pod_uid = uid
                ledger.record_pod(pod_ns, pod_name or "", uid)

                # Wait for pod phase Running.
                deadline = time.monotonic() + cfg.timeout_s
                while time.monotonic() < deadline:
                    gcode, pod_obj = kube_client.request(
                        "GET",
                        f"/api/v1/namespaces/{pod_ns}/pods/{pod_name}",
                        timeout_s=cfg.timeout_s,
                    )
                    if gcode == 200:
                        phase = pod_obj.get("status", {}).get("phase")
                        if phase == "Running":
                            return {"namespace": pod_ns, "name": pod_name, "uid": uid}
                        if phase in ("Failed", "Succeeded"):
                            raise GateError(
                                f"test pod {pod_ns}/{pod_name} entered terminal phase {phase}"
                            )
                    time.sleep(0.5)
                raise GateError(f"timed out waiting for test pod {pod_ns}/{pod_name} Running")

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
            res = registry.run(
                [crictl_exec, "--runtime-endpoint", runtime_ep, "pods", "-o", "json"],
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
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
        def check_ps() -> dict[str, Any]:
            res = registry.run(
                [crictl_exec, "--runtime-endpoint", runtime_ep, "ps", "-a", "-o", "json"],
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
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

            # Cross-check pod-filtered listing does not leak foreign sandbox containers.
            scoped_res = registry.run(
                [
                    crictl_exec,
                    "--runtime-endpoint",
                    runtime_ep,
                    "ps",
                    "--pod",
                    sandbox_id,
                    "-a",
                    "-o",
                    "json",
                ],
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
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
            full_res = registry.run(
                [crictl_exec, "--runtime-endpoint", runtime_ep, "logs", container_id],
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
            expect_eq(
                full_res.returncode,
                0,
                f"crictl logs failed (rc={full_res.returncode}, stderr={full_res.stderr!r})",
            )
            tail_res = registry.run(
                [
                    crictl_exec,
                    "--runtime-endpoint",
                    runtime_ep,
                    "logs",
                    "--tail",
                    str(cfg.tail_n),
                    container_id,
                ],
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
            expect_eq(
                tail_res.returncode,
                0,
                f"crictl logs --tail failed (rc={tail_res.returncode}, stderr={tail_res.stderr!r})",
            )
            ts_res = registry.run(
                [crictl_exec, "--runtime-endpoint", runtime_ep, "logs", "-t", container_id],
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
            expect_eq(
                ts_res.returncode,
                0,
                f"crictl logs -t failed (rc={ts_res.returncode}, stderr={ts_res.stderr!r})",
            )
            tail_ts_res = registry.run(
                [
                    crictl_exec,
                    "--runtime-endpoint",
                    runtime_ep,
                    "logs",
                    "--tail",
                    str(cfg.tail_n),
                    "-t",
                    container_id,
                ],
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
            expect_eq(
                tail_ts_res.returncode,
                0,
                f"crictl logs --tail -t failed (rc={tail_ts_res.returncode})",
            )
            bogus_logs = registry.run(
                [
                    crictl_exec,
                    "--runtime-endpoint",
                    runtime_ep,
                    "logs",
                    "nonexistent-container-id-0000",
                ],
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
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

        # 9. `crictl exec` (exit 0 + exact non-zero exit propagation + stdout/stderr separation).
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
            ok_res = registry.run(
                [
                    crictl_exec,
                    "--runtime-endpoint",
                    runtime_ep,
                    "exec",
                    container_id,
                    "sh",
                    "-c",
                    ok_cmd,
                ],
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
            fail_res = registry.run(
                [
                    crictl_exec,
                    "--runtime-endpoint",
                    runtime_ep,
                    "exec",
                    container_id,
                    "sh",
                    "-c",
                    fail_cmd,
                ],
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
            bogus_res = registry.run(
                [
                    crictl_exec,
                    "--runtime-endpoint",
                    runtime_ep,
                    "exec",
                    "nonexistent-container-id-0000",
                    "true",
                ],
                env=cfg.env_override,
                timeout_s=cfg.timeout_s,
            )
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
            )

        record_check("crictl_exec", check_exec)

        # 10. Native-runtime `rustkube ctl` inspection equivalent & CLI doc verification.
        if cfg.rustkube_ctl_bin:
            native_target: ExpectedPod | None = None
            if cfg.native_pod_name and cfg.native_pod_uid:
                native_target = ExpectedPod(
                    name=cfg.native_pod_name,
                    namespace=cfg.native_pod_namespace,
                    uid=cfg.native_pod_uid,
                    container_name=cfg.native_container_name,
                )

            def check_native_ctl() -> dict[str, Any]:
                staged_ctl = stage_verified_binary(
                    cfg.rustkube_ctl_bin or "",
                    ctl_stage_dir,
                    Path(cfg.rustkube_ctl_bin or "rustkube").name,
                    expected_sha256=None,
                    pinned_table={},
                    allow_unpinned=True,
                )
                return validate_rustkube_ctl_native(
                    staged_ctl.staged_path,
                    registry,
                    native_socket_path=cfg.native_runtime_socket,
                    native_target=native_target,
                    expected_log_lines=cfg.expected_log_lines,
                    tail_n=cfg.tail_n,
                    doc_source_paths=cfg.doc_source_paths or None,
                    env=cfg.env_override,
                    timeout_s=cfg.timeout_s,
                )

            record_check("rustkube_ctl_native_inspection", check_native_ctl)
        else:
            gate_ineligible_reasons.append("rustkube-ctl-native-inspection-not-exercised")
            checks.append(
                {
                    "name": "rustkube_ctl_native_inspection",
                    "status": "SKIP",
                    "detail": "--rustkube-ctl-bin not provided",
                    "duration_s": 0.0,
                }
            )

    except Interrupted as exc:
        cancelled = True
        fatal_error = str(exc)
        gate_ineligible_reasons.append("cancelled-by-signal")
    except BaseException as exc:
        fatal_error = str(exc)
    finally:
        # Shielded deterministic teardown (signals deferred).
        with guard.defer():
            cleanup_report["attempted"] = True

            # Clean up any Kubernetes API test pods we created.
            if kube_client is not None and ledger.pods:
                for p_ns, p_name, p_uid in list(ledger.pods):
                    try:
                        dcode, _ = kube_client.request(
                            "DELETE",
                            f"/api/v1/namespaces/{p_ns}/pods/{p_name}",
                            {
                                "gracePeriodSeconds": 0,
                                "preconditions": {"uid": p_uid},
                            },
                            timeout_s=cfg.timeout_s,
                        )
                        if dcode not in (200, 202, 404):
                            cleanup_report["errors"].append(
                                f"DELETE pod {p_ns}/{p_name} (uid={p_uid}) returned HTTP {dcode}"
                            )
                        else:
                            # Confirm pod UID is gone.
                            dl = time.monotonic() + min(cfg.timeout_s, 15.0)
                            gone = False
                            while time.monotonic() < dl:
                                gc, gdoc = kube_client.request(
                                    "GET",
                                    f"/api/v1/namespaces/{p_ns}/pods/{p_name}",
                                    timeout_s=cfg.timeout_s,
                                )
                                if gc == 404 or gdoc.get("metadata", {}).get("uid") != p_uid:
                                    gone = True
                                    break
                                time.sleep(0.3)
                            if gone:
                                cleanup_report["removed_pods"].append(f"{p_ns}/{p_name}:{p_uid}")
                            else:
                                cleanup_report["errors"].append(
                                    f"pod {p_ns}/{p_name} (uid={p_uid}) still present after DELETE"
                                )
                    except BaseException as exc:
                        cleanup_report["errors"].append(
                            f"pod cleanup error for {p_ns}/{p_name}: {exc}"
                        )

            # Clean up any harness-owned CRI containers & sandboxes via staged crictl.
            if (
                staged_crictl is not None
                and cfg.runtime_endpoint
                and (ledger.container_ids or ledger.sandbox_ids)
            ):
                cri_clean = cleanup_cri_ledger(
                    staged_crictl.staged_path,
                    cfg.runtime_endpoint,
                    ledger,
                    registry,
                    env=cfg.env_override,
                    timeout_s=cfg.timeout_s,
                )
                cleanup_report["removed_containers"] = cri_clean["removed_containers"]
                cleanup_report["removed_sandboxes"] = cri_clean["removed_sandboxes"]
                cleanup_report["errors"].extend(cri_clean["errors"])

            # Terminate any remaining owned subprocess groups.
            pg_errs = registry.terminate_all(grace_s=3.0)
            cleanup_report["stopped_pgids"] = list(registry.stopped_pgids)
            cleanup_report["errors"].extend(pg_errs)

            # Only remove workdir if all child PGIDs stopped cleanly.
            if workdir is not None:
                if pg_errs:
                    cleanup_report["errors"].append(
                        f"preserving workdir {workdir.path} because child PGID teardown failed"
                    )
                else:
                    try:
                        workdir.cleanup()
                    except BaseException as exc:
                        cleanup_report["errors"].append(f"workdir cleanup failed: {exc}")

            cleanup_report["ok"] = len(cleanup_report["errors"]) == 0
        guard.uninstall()

    passed_count = sum(1 for c in checks if c["status"] == "PASS")
    failed_count = sum(1 for c in checks if c["status"] == "FAIL")
    skipped_count = sum(1 for c in checks if c["status"] == "SKIP")

    if not cleanup_report["ok"]:
        checks.append(
            {
                "name": "deterministic_cleanup",
                "status": "FAIL",
                "detail": "; ".join(cleanup_report["errors"]),
                "duration_s": 0.0,
            }
        )
        failed_count += 1
    else:
        checks.append(
            {
                "name": "deterministic_cleanup",
                "status": "PASS",
                "detail": "all harness-owned resources and PGIDs cleaned",
                "duration_s": 0.0,
            }
        )
        passed_count += 1

    if not cfg.strict_release_gate:
        gate_ineligible_reasons.append("non-strict-mode")
    if skipped_count > 0:
        gate_ineligible_reasons.append("required-checks-skipped")

    verdict = "PASS" if (failed_count == 0 and fatal_error is None and not cancelled) else "FAIL"
    counts_for_gate = (
        verdict == "PASS"
        and cfg.strict_release_gate
        and len(gate_ineligible_reasons) == 0
        and skipped_count == 0
        and crictl_meta["sha256_verified"] is True
        and not cfg.allow_system_crictl
    )

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "gate": GATE_ID,
        "mode": "self-test-live" if cfg.is_self_test else "live",
        "strict_release_gate": cfg.strict_release_gate,
        "verdict": verdict,
        "counts_for_gate": counts_for_gate,
        "gate_ineligible_reasons": sorted(set(gate_ineligible_reasons)),
        "fatal_error": fatal_error,
        "started_at": started_at,
        "finished_at": utc_now_iso(),
        "duration_s": round(time.monotonic() - t_start, 4),
        "crictl": crictl_meta,
        "binaries": binaries_meta,
        "checks": checks,
        "cleanup": cleanup_report,
        "summary": {
            "total": len(checks),
            "passed": passed_count,
            "failed": failed_count,
            "skipped": skipped_count,
        },
    }

    if cfg.report_json:
        write_report_atomic(Path(cfg.report_json), report)

    return (0 if verdict == "PASS" else 1), report


# ---------------------------------------------------------------------------
# Hermetic `--self-test` & Mutation-Killing Suite (Zero network/cluster/sudo)
# ---------------------------------------------------------------------------

FAKE_CRICTL_SCRIPT = r'''#!/usr/bin/env python3
"""Hermetic fake `crictl` binary for `tools/crictl/test_crictl.py --self-test`."""
import json
import os
import sys
from pathlib import Path

STATE_FILE = Path(os.environ["FAKE_CRI_STATE"])
DELEGATED_EP = os.environ["FAKE_DELEGATED_EP"]
NATIVE_EP = os.environ["FAKE_NATIVE_EP"]
MUTATION = os.environ.get("FAKE_CRICTL_MUTATION", "")


def load_state():
    return json.loads(STATE_FILE.read_text(encoding="utf-8"))


def save_state(st):
    STATE_FILE.write_text(json.dumps(st), encoding="utf-8")


def main():
    args = sys.argv[1:]
    endpoint = ""
    i = 0
    rest = []
    while i < len(args):
        if args[i] == "--runtime-endpoint" and i + 1 < len(args):
            endpoint = args[i + 1]
            i += 2
            continue
        if args[i].startswith("--runtime-endpoint="):
            endpoint = args[i].split("=", 1)[1]
            i += 1
            continue
        rest.append(args[i])
        i += 1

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

    if endpoint != DELEGATED_EP:
        sys.stderr.write(f"unknown runtime endpoint: {endpoint}\n")
        return 1

    st = load_state()

    if cmd == "version":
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
        if is_fail:
            out_s = "RK_CRICTL_EXEC_FAIL_STDOUT\n"
            err_s = "RK_CRICTL_EXEC_FAIL_STDERR\n"
            rc = 42
            if MUTATION == "exec_mask_nonzero_zero":
                rc = 0
            elif MUTATION == "exec_collapse_nonzero_one":
                rc = 1
        else:
            out_s = "RK_CRICTL_EXEC_STDOUT_OK\n"
            err_s = "RK_CRICTL_EXEC_STDERR_OK\n"
            rc = 0
        if MUTATION == "exec_merge_stderr_stdout":
            sys.stdout.write(out_s + err_s)
            return rc
        sys.stdout.write(out_s)
        sys.stderr.write(err_s)
        return rc

    if cmd in ("stop", "rm"):
        cid = sub[0] if sub else ""
        if cmd == "rm" and MUTATION == "cleanup_leak_container":
            return 0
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
    prog = Path(sys.argv[0]).name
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


def run_self_test(report_json: str | None = None) -> int:
    """Run 100% hermetic unit tests, happy-path E2E run, and 35 mutation-killing tests."""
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
                rustkube_ctl_bin=str(fake_rk_path),
                server_single_bin=None,
                kubelet_bin=None,
                pod_name="cri-gate-pod",
                pod_namespace="rk-cri-test",
                pod_uid="11111111-2222-3333-4444-555555555555",
                container_name="app",
                kubelet_container_id="rk-cid-app-001",
                native_pod_name="native-gate-pod",
                native_pod_namespace="rk-native-test",
                native_pod_uid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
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

        # ---- Mutation-Killing Suite (37 targeted mutations) ----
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
    p.add_argument("--native-pod-name", help="Optional native-runtime pod name for `rustkube ctl` live check.")
    p.add_argument("--native-pod-namespace", default="default", help="Native pod namespace.")
    p.add_argument("--native-pod-uid", help="Optional native-runtime pod UID for `rustkube ctl` live check.")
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
    rc, report = run_live(cfg)
    print(
        f"[test-crictl] verdict={report['verdict']} "
        f"counts_for_gate={report['counts_for_gate']} "
        f"passed={report['summary']['passed']}/{report['summary']['total']}"
    )
    if report["fatal_error"]:
        sys.stderr.write(f"ERROR: {report['fatal_error']}\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
