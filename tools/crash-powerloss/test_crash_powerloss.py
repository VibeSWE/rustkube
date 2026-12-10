#!/usr/bin/env python3
"""Phase-3 test-gate `test-crash-powerloss`: power-loss and crash-kill qualification.

Drives the shipped release `rustkube-server-single` binary (from `--bin-dir`) with
a durable fdatasync WAL (`--wal-fdatasync`; `--allow-volatile-wal` and
`--ephemeral` are refused) through deterministic crash-point injection:

  kill       N `SIGKILL` cycles (default 10; the graph exit criterion is 1000)
             under concurrent ConfigMap / Secret / Lease / Deployment writes.
             Every write intent and every HTTP 200/201 acknowledgement
             `(key, uid, rv, value_sha256)` is written and fsync'd to an oracle
             ledger BEFORE in-memory state updates and BEFORE `SIGKILL` is
             delivered under the ledger lock. After every restart on the same
             `--data-dir`, recovery is verified directly against the reloaded
             persisted ledger file on disk: zero acknowledged writes lost (exact
             UID + full application-field content digest, `rv >= acked_rv`),
             monotonic server list RV, exact `-SIGKILL` exit status, the WAL
             directory `flock` released, and zero owned orphan processes. The
             FIRST lost or divergent acked write (or list-RV regression) aborts
             the run at once (`DurabilityViolation`), logging the exact key,
             cycle and expected vs observed uid / RV / value SHA-256 / status.
             `--runtime real` (no `--fake-runtime`; an externally supervised
             runtime, `--spawn-runtime` refused) also runs a sentinel Pod: after
             EVERY restart its containers must be re-adopted (same UID, pod IP,
             containerID, restartCount, startedAt; Running+Ready for a settle
             window) and no netns / IPAM / CNI-result / pod-dir entry or mount
             under `--leak-path` may appear; deleting it must restore the
             pre-pod baseline. Any miss aborts the run (`RuntimeViolation`).
  watch      After the last recovery: Watch from the current RV streams the
             exact ADDED/MODIFIED/DELETED sequence of fresh CRUD writes with
             strictly increasing RVs; a Watch resumed from the pre-crash RV
             captured strictly before `SIGKILL` must answer explicit 410 Gone
             or stream BOTH every acknowledged pre-crash ConfigMap update
             committed after that cursor and the post-cursor probe mutations;
             fresh Secret CRUD succeeds; and `SIGTERM` exits 0 with lock free.
  torn-tail  A deterministic torn trailing frame (only its first 4 KiB block of
             a 2-block rk-wal v2 frame) is written into the active segment via
             an `O_RDWR|O_NOFOLLOW` FD confined inside the pinned run dir;
             restart must recover cleanly, accept a follow-up write batch, shut
             down cleanly, and persist that entire follow-up batch across a
             second restart before recovery is marked verified.
  midfile    One byte inside the CRC-covered payload of a frame that is
             followed by valid frames (preferring an older segment) is flipped
             via an `O_RDWR|O_NOFOLLOW` FD; the server must fail closed with a
             WAL-corruption-specific non-signal non-zero exit (the terminating
             fatal diagnostic must name the WAL corruption) leaving the
             entire store/WAL directory inventory and SHA-256 hashes untouched,
             or recover every acknowledged write exactly and exit 0 on SIGTERM.

The harness speaks the RustKube API with mTLS credentials parsed from
`<data-dir>/admin.kubeconfig`, verifies server identity (`/version`
`compiler == "rustc"` and `gitCommit == "rustkube"`), tracks owned child
processes without killing unrelated observers (a numeric PGID/SID is trusted
only while its leader is provably the same process) and reports every owned
process it could not prove dead, pins its run directory under a trusted
(root/euid-owned, non-group/world-writable unless sticky) path and performs all
of its own writes relative to the pinned FD, deletes it via `remove_pinned_tree`
without crossing mount boundaries ONLY after a passing run (a failed, refused or
interrupted run always keeps the run dir and its acked-write ledgers, and prints
their paths), redacts sensitive flags/credentials from all
report fields, and writes a structured JSON report atomically (`0600`,
`O_CREAT|O_EXCL|O_NOFOLLOW`, refusing symlink destinations). A publication that
fails after `rename` or is cancelled by SIGTERM/SIGINT is retracted or
re-published as FAIL: a passing report never outlives a non-zero exit.
Partial/prep runs report `outcome="prep-pass"` and `counts_for_gate=False`;
`outcome="PASS"` and `counts_for_gate=True` require satisfying all gate criteria:
all scenarios, >= 1000 kills under write load, verified read-back, and
`--runtime real` sentinel evidence on every kill cycle (never `--fake-runtime`).
Exit status: 0 pass/prep-pass, 1 verification failure, 2 refusal.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import errno
import fcntl
import hashlib
import http.client
import json
import os
import pathlib
import queue
import random
import re
import secrets
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from typing import Any, Callable, Iterable

NODE_ID = "test-crash-powerloss"
REPORT_SCHEMA = "rustkube.io/crash-powerloss-report/v1"
SERVER_BIN = "rustkube-server-single"
# Never passed to the server: power-loss qualification needs a durable WAL.
FORBIDDEN_SERVER_FLAGS = ("--allow-volatile-wal", "--ephemeral")
# Filesystems whose contents do not survive power loss.
VOLATILE_FSTYPES = frozenset({"tmpfs", "ramfs", "devtmpfs", "hugetlbfs"})
RUN_DIR_PREFIX = "rk-crash-powerloss-"
DEFAULT_NAMESPACE = "crash-powerloss"
PAYLOAD_ANNOTATION = "crash-powerloss.rustkube.io/payload"
HARNESS_LABEL_KEYS = ("app",)
SCENARIOS = ("kill", "watch", "torn-tail", "midfile")
EXPECTED_IDENTITY = {"compiler": "rustc", "gitCommit": "rustkube"}
TARGET_INJECTED_CRASHES = 1000
LOG_TAIL_BYTES = 2000
OWNER_ENV_VAR = "_RK_CPL_OWNER"
# `--runtime`: `fake` (in-memory kubelet runtime, prep only) or `real` (the release
# binary's real pod runtime, e.g. an externally supervised rustkube-rt): only `real`
# can exercise the graph criteria "no leaked netns/IP/mount" and "containers re-adopted".
RUNTIME_FAKE = "fake"
RUNTIME_REAL = "real"
RUNTIME_MODES = (RUNTIME_FAKE, RUNTIME_REAL)
# Real-runtime refusals: `--spawn-runtime` ties the runtime (and every container) to the
# server process, so a server SIGKILL could never prove re-adoption by a surviving runtime.
REAL_RUNTIME_FORBIDDEN_FLAGS = ("--fake-runtime", "--spawn-runtime")
CRITERION_NO_LEAKS = "no leaked netns/IP/mount"
CRITERION_READOPTED = "containers re-adopted"
RUNTIME_CRITERIA = (CRITERION_NO_LEAKS, CRITERION_READOPTED)
# Host state a real pod runtime allocates per pod (rk-cni netns dir, CNI IPAM and result
# journal, kubelet pod dirs); extended / replaced with repeatable `--leak-path`.
DEFAULT_LEAK_PATHS = (
    "/run/netns",
    "/var/run/netns",
    "/var/lib/cni/networks",
    "/var/lib/cni/results",
    "/var/lib/kubelet/pods",
    "/run/rustkube",
)
DEFAULT_SENTINEL_IMAGE = "registry.k8s.io/pause:3.10"
SENTINEL_POD_NAME = "cpl-sentinel"
LEAK_SCAN_DEPTH = 2
REDACTED = "<REDACTED>"

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_REFUSED = 2


class VerificationError(Exception):
    """A qualification check failed (exit 1)."""


class DurabilityViolation(VerificationError):
    """The FIRST lost or divergent acknowledged write found after a restart (fail fast).

    Raised by `_verify_restart` the moment one violation is seen: the run never
    continues past (or silently swallows) a durability violation. `violation` holds
    the exact key, cycle, verdict and expected-vs-observed uid / RV / value digest /
    HTTP status; the oracle ledger and run directory are preserved for post-mortem.
    """

    def __init__(self, label: str, violation: dict[str, Any], prior_failures: Iterable[str] = ()) -> None:
        self.label = label
        self.violation = violation
        self.prior_failures = list(prior_failures)
        # Scenario fields captured before the abort (e.g. restart outcomes), kept in the report.
        self.context: dict[str, Any] = {}
        super().__init__(format_violation(label, violation))

    def partial_result(self) -> dict[str, Any]:
        """Scenario result recorded when the scenario aborted on this violation."""
        lost = 1 if self.violation.get("verdict") == VERDICT_LOST else 0
        return {
            **self.context,
            "passed": False,
            "failures": [*self.prior_failures, str(self)],
            "aborted": "fail-fast-durability-violation",
            "first_violation": self.violation,
            "lost_acknowledged_writes": lost,
            "durability_violations": 1,
            "recovery_verified": False,
            "readback_status": "violations",
        }


class RuntimeViolation(VerificationError):
    """The FIRST real-runtime gate violation (container not re-adopted, or a leaked
    netns / IPAM / mount entry). Fails the run immediately, like `DurabilityViolation`."""

    def __init__(self, label: str, violation: dict[str, Any], runtime_checks: dict[str, Any] | None = None) -> None:
        self.label = label
        self.violation = violation
        self.runtime_checks = dict(runtime_checks or {})
        self.prior_failures: list[str] = []
        super().__init__(
            f"{label}: cycle {violation.get('cycle')}: {violation.get('verdict')} {violation.get('key')}: "
            f"expected [{violation.get('expected')}] observed [{violation.get('observed')}]"
        )

    def partial_result(self) -> dict[str, Any]:
        rc = {**self.runtime_checks, "readoption_verified": False, "leak_checks_verified": False}
        return {
            "passed": False,
            "failures": [*self.prior_failures, str(self)],
            "aborted": "fail-fast-runtime-violation",
            "first_violation": self.violation,
            "runtime_checks": rc,
            "lost_acknowledged_writes": 0,
            "durability_violations": 0,
            "recovery_verified": False,
            "readback_status": "aborted",
        }


class LedgerIOError(VerificationError):
    """Fatal oracle ledger I/O error (never swallowed as a transport error)."""


class SafetyError(Exception):
    """The harness refused to run (volatile WAL, wrong server identity, symlink, bad input; exit 2)."""


class SignalInterrupt(KeyboardInterrupt):
    """Clean cancellation triggered by SIGTERM/SIGINT."""


def log(msg: str) -> None:
    sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] [crash-powerloss] {msg}\n")
    sys.stderr.flush()


# ---------------------------------------------------------------------------
# Redaction and structured diagnostics (P1-14)
# ---------------------------------------------------------------------------

_SENSITIVE_FLAG_NAME_RE = re.compile(
    r"(?:^|-)(?:bootstrap-token|token|secret|password|passwd|kubeconfig|private-key|"
    r"key-file|keyfile|tls-key|ca-key|signing-key|encryption-key|credential|bearer|"
    r"apikey|api-key|client-key|auth-header|client-cert|tls-cert)(?:$|-)|"
    r"(?:-(?:key|keys|cert|pem|token|secret|password|kubeconfig))$",
    re.IGNORECASE,
)
_FLAG_IN_TEXT_RE = re.compile(
    r"(--[a-zA-Z0-9][a-zA-Z0-9_-]*)(?:=|\s+)([^\s'\"`,;]+)"
)
_BEARER_RE = re.compile(r"\b(Bearer)\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE|RSA|EC)-----.*?"
    r"-----END [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE|RSA|EC)-----",
    re.DOTALL,
)
_KUBECONFIG_B64_RE = re.compile(
    r"\b(client-key-data|client-certificate-data|certificate-authority-data)\s*:\s*['\"]?[A-Za-z0-9+/=]+['\"]?",
    re.IGNORECASE,
)
_JSON_SECRET_FIELD_RE = re.compile(
    r'("(?:token|bootstrap_token|bootstrapToken|password|passwd|secret|client-key-data|'
    r'privateKey|authorization|apiKey|api_key)"\s*:\s*)"[^"]*"',
    re.IGNORECASE,
)
_SECRET_PATH_RE = re.compile(
    r"(?:(?:/[^\s'\"`,;:]*)?(?:admin\.kubeconfig|[^\s'\"`,;:/]+\.kubeconfig|"
    r"(?:client|ca|server|tls|service-account)[^\s'\"`,;:/]*\.key))\b"
)


def is_sensitive_flag(flag: str) -> bool:
    """True when a CLI flag name carries credentials, tokens, keys, secrets, or kubeconfig paths."""
    if not flag.startswith("-"):
        return False
    name = flag.lstrip("-").split("=", 1)[0]
    if not name or name == "keys-per-writer":
        return False
    return bool(_SENSITIVE_FLAG_NAME_RE.search(name))


def extract_sensitive_values(argv: list[str]) -> list[str]:
    """Collect raw values passed to sensitive flags so they can be scrubbed from logs/errors."""
    vals: list[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg.startswith("-"):
            if "=" in arg:
                flag, val = arg.split("=", 1)
                if is_sensitive_flag(flag) and val:
                    vals.append(val)
            elif is_sensitive_flag(arg) and i + 1 < len(argv) and not argv[i + 1].startswith("-"):
                vals.append(argv[i + 1])
                i += 1
        i += 1
    return sorted({v for v in vals if len(v) >= 4}, key=len, reverse=True)


def redact_argv(argv: list[str]) -> list[str]:
    """Return a copy of `argv` with values of sensitive flags replaced by `<REDACTED>`."""
    out: list[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg.startswith("-"):
            if "=" in arg:
                flag, _val = arg.split("=", 1)
                if is_sensitive_flag(flag):
                    out.append(f"{flag}={REDACTED}")
                else:
                    out.append(arg)
            elif is_sensitive_flag(arg):
                out.append(arg)
                if i + 1 < len(argv) and not argv[i + 1].startswith("-"):
                    out.append(REDACTED)
                    i += 1
            else:
                out.append(arg)
        else:
            out.append(arg)
        i += 1
    return out


def redact_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub credentials, sensitive CLI flag values, PEM blocks, and secret paths from `text`."""
    if not text:
        return text
    out = _PEM_RE.sub("<REDACTED-PEM>", text)
    for sec in extra_secrets:
        if sec and len(sec) >= 4:
            out = out.replace(sec, REDACTED)

    def _repl_flag(m: re.Match[str]) -> str:
        flag = m.group(1)
        if is_sensitive_flag(flag):
            return f"{flag}={REDACTED}"
        return m.group(0)

    out = _FLAG_IN_TEXT_RE.sub(_repl_flag, out)
    out = _BEARER_RE.sub(rf"\1 {REDACTED}", out)
    out = _KUBECONFIG_B64_RE.sub(rf"\1: {REDACTED}", out)
    out = _JSON_SECRET_FIELD_RE.sub(rf'\1"{REDACTED}"', out)
    out = _SECRET_PATH_RE.sub("<REDACTED-PATH>", out)
    return out


def api_error_summary(status: int, body: Any, extra_secrets: Iterable[str] = ()) -> dict[str, Any]:
    """Structured safe summary of an API error response (never dumps raw Secret/object bodies)."""
    if isinstance(body, dict):
        summary: dict[str, Any] = {"status": status}
        for field in ("kind", "reason", "code"):
            if body.get(field) is not None:
                summary[field] = body.get(field)
        msg = body.get("message")
        if isinstance(msg, str) and msg:
            summary["message"] = redact_text(msg, extra_secrets)[:200]
        return summary
    return {"status": status, "body_bytes": len(str(body)) if body is not None else 0}


def structured_error_detail(exc: BaseException, extra_secrets: Iterable[str] = ()) -> dict[str, Any]:
    """Structured exception metadata (redacted message + filename/line/func frames, no raw traceback)."""
    tb = traceback.extract_tb(exc.__traceback__) if exc.__traceback__ is not None else []
    frames = [
        {"file": pathlib.Path(fr.filename).name, "line": fr.lineno, "func": fr.name}
        for fr in tb[-10:]
    ]
    return {
        "type": type(exc).__name__,
        "message": redact_text(str(exc), extra_secrets)[:500],
        "frames": frames,
    }


# ---------------------------------------------------------------------------
# CRC32C (Castagnoli, reflected 0x82F63B78) — matches crates/rk-wal/src/crc32c.rs
# ---------------------------------------------------------------------------

CRC32C_POLY = 0x82F63B78


def _crc32c_table() -> list[int]:
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ CRC32C_POLY if c & 1 else c >> 1
        table.append(c)
    return table


_CRC_TABLE = _crc32c_table()


def crc32c(data: bytes, crc: int = 0) -> int:
    """CRC32C of `data`, continuing from a previous `crc32c` result `crc`."""
    c = crc ^ 0xFFFFFFFF
    table = _CRC_TABLE
    for b in data:
        c = table[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Pinned directories, mount-boundary checks, and confined FD I/O (P1-12)
# ---------------------------------------------------------------------------

_OCTAL_ESC_BYTES_RE = re.compile(rb"\\([0-7]{3})")
_MNT_ID_RE = re.compile(r"^mnt_id:\s*(\d+)\s*$", re.MULTILINE)


def fd_mount_id(fd: int) -> int:
    """Read Linux `mnt_id` for an open file descriptor from `/proc/self/fdinfo/<fd>`."""
    try:
        info = pathlib.Path(f"/proc/self/fdinfo/{fd}").read_text(encoding="utf-8")
    except OSError as e:
        raise SafetyError(f"cannot read mount id for fd {fd}: {e}") from e
    m = _MNT_ID_RE.search(info)
    if m is None:
        raise SafetyError(f"mnt_id missing from /proc/self/fdinfo/{fd}")
    return int(m.group(1))


def _unescape_mount_bytes(path: bytes) -> bytes:
    return _OCTAL_ESC_BYTES_RE.sub(lambda m: bytes([int(m.group(1), 8)]), path)


def parse_mountinfo_bytes(raw: bytes) -> list[tuple[int, int, bytes, bytes]]:
    """Parse raw-bytes `/proc/self/mountinfo` into `(mnt_id, parent_id, mnt_point_bytes, fstype_bytes)`."""
    entries: list[tuple[int, int, bytes, bytes]] = []
    for line in raw.splitlines():
        pre, sep, post = line.partition(b" - ")
        fields = pre.split(b" ")
        post_fields = post.split(b" ")
        if not sep or len(fields) < 5 or not post_fields or not post_fields[0]:
            continue
        try:
            mnt_id = int(fields[0])
            parent_id = int(fields[1])
        except ValueError:
            continue
        mnt_point = _unescape_mount_bytes(fields[4])
        fstype = post_fields[0]
        entries.append((mnt_id, parent_id, mnt_point, fstype))
    return entries


@dataclasses.dataclass
class PinnedDir:
    """A run directory pinned by an open `O_DIRECTORY|O_NOFOLLOW` FD and `(st_dev, st_ino, mnt_id)`."""

    path: pathlib.Path
    fd: int
    st_dev: int
    st_ino: int
    mnt_id: int
    closed: bool = False
    parent_fd: int | None = None
    parent_st_dev: int | None = None
    parent_st_ino: int | None = None

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            try:
                os.close(self.fd)
            except OSError:
                pass
            if self.parent_fd is not None:
                try:
                    os.close(self.parent_fd)
                except OSError:
                    pass
                self.parent_fd = None


def pin_dir(path: pathlib.Path) -> PinnedDir:
    """Open `path` with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW` and record `(st_dev, st_ino, mnt_id)`."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        raise SafetyError(f"cannot pin directory {path}: {e}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise SafetyError(f"pinned path is not a directory: {path}")
        mnt_id = fd_mount_id(fd)
        return PinnedDir(path=path, fd=fd, st_dev=st.st_dev, st_ino=st.st_ino, mnt_id=mnt_id)
    except Exception:
        os.close(fd)
        raise


def trusted_dir_violation(st: os.stat_result, euid: int) -> str | None:
    """Why a directory on the run-dir path is NOT trusted against entry swaps, or None (R3 P1-4).

    Only the effective user and root may own it, and it must not be group/world
    writable unless sticky (sticky + root/euid owner: nobody else can rename our
    entries). An euid-owned group-writable non-sticky directory is refused too:
    any group member could rename the pinned run dir away and plant a decoy.
    """
    if st.st_uid not in (euid, 0):
        return f"owned by uid {st.st_uid}"
    if (st.st_mode & 0o022) != 0 and (st.st_mode & stat.S_ISVTX) == 0:
        return f"non-sticky group/world-writable (mode {oct(stat.S_IMODE(st.st_mode))})"
    return None


def _open_trusted_dir_chain(path: pathlib.Path) -> int:
    """Open `path` via an `openat(O_NOFOLLOW)` chain from `/`, refusing any untrusted component (R3 P1-4)."""
    real = pathlib.Path(os.path.realpath(path))
    euid = os.geteuid()
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        walked = pathlib.Path("/")
        for part in ("",) + real.parts[1:]:
            if part:
                walked = walked / part
                try:
                    nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                except OSError as e:
                    raise SafetyError(f"cannot open --work-dir component {walked}: {e}") from e
                os.close(fd)
                fd = nxt
            why = trusted_dir_violation(os.fstat(fd), euid)
            if why is not None:
                raise SafetyError(f"refusing --work-dir {path}: path component {walked} is {why}")
        return fd
    except BaseException:
        os.close(fd)
        raise


def create_pinned_run_dir(work_dir: pathlib.Path, prefix: str = RUN_DIR_PREFIX) -> PinnedDir:
    """Create and pin a private `0700` run directory via openat/mkdirat without a TOCTOU window."""
    if work_dir.is_symlink():
        raise SafetyError(f"refusing symlink --work-dir: {work_dir}")
    try:
        parent_fd = _open_trusted_dir_chain(work_dir)
    except OSError as e:
        raise SafetyError(f"cannot open --work-dir {work_dir}: {e}") from e
    child_fd: int | None = None
    try:
        parent_st = os.fstat(parent_fd)
        if not stat.S_ISDIR(parent_st.st_mode):
            raise SafetyError(f"--work-dir {work_dir} is not a directory")
        euid = os.geteuid()
        why_parent = trusted_dir_violation(parent_st, euid)
        if why_parent is not None:
            raise SafetyError(f"refusing --work-dir {work_dir}: {why_parent}")
        parent_mnt = fd_mount_id(parent_fd)
        name: str | None = None
        for _ in range(32):
            cand = f"{prefix}{secrets.token_hex(12)}"
            try:
                os.mkdir(cand, 0o700, dir_fd=parent_fd)
                name = cand
                break
            except FileExistsError:
                continue
        if name is None:
            raise SafetyError(f"failed to allocate unique run directory under {work_dir}")
        try:
            child_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.ENOTDIR):
                raise SafetyError(f"refusing symlink/non-dir swap creating run directory under {work_dir}") from e
            raise SafetyError(f"cannot pin newly created run directory {name!r}: {e}") from e
        st = os.fstat(child_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise SafetyError(f"newly created run directory {name!r} is not a directory")
        if st.st_uid != euid:
            raise SafetyError(f"refusing run directory {name!r}: owner uid {st.st_uid} != {euid} (possible swap)")
        if (st.st_mode & 0o077) != 0:
            raise SafetyError(
                f"refusing run directory {name!r}: unexpected permissions {oct(stat.S_IMODE(st.st_mode))} (possible swap)"
            )
        os.fchmod(child_fd, 0o700)
        mnt_id = fd_mount_id(child_fd)
        if st.st_dev != parent_st.st_dev or mnt_id != parent_mnt:
            raise SafetyError(f"refusing run directory {name!r}: crossed device/mount boundary (possible swap)")
        if st.st_nlink == 0 or st.st_nlink > 2:
            raise SafetyError(f"refusing run directory {name!r}: unexpected link count {st.st_nlink} (possible swap)")
        os.lseek(child_fd, 0, os.SEEK_SET)
        if os.listdir(child_fd):
            raise SafetyError(f"refusing run directory {name!r}: pre-existing contents detected (possible swap)")
        l_st = os.lstat(name, dir_fd=parent_fd)
        if (l_st.st_dev, l_st.st_ino) != (st.st_dev, st.st_ino):
            raise SafetyError(f"refusing run directory {name!r}: directory entry changed before pinning")
        pinned = PinnedDir(
            path=work_dir / name,
            fd=child_fd,
            st_dev=st.st_dev,
            st_ino=st.st_ino,
            mnt_id=mnt_id,
            parent_fd=parent_fd,
            parent_st_dev=parent_st.st_dev,
            parent_st_ino=parent_st.st_ino,
        )
        child_fd = None
        parent_fd = -1
        return pinned
    finally:
        if child_fd is not None:
            try:
                os.close(child_fd)
            except OSError:
                pass
        if parent_fd >= 0:
            try:
                os.close(parent_fd)
            except OSError:
                pass


def _check_no_mounts_under_pinned(pinned: PinnedDir, mountinfo_bytes: bytes | None = None) -> None:
    """Refuse teardown if `/proc/self/mountinfo` shows any mount at or beneath `pinned.path`."""
    raw = pathlib.Path("/proc/self/mountinfo").read_bytes() if mountinfo_bytes is None else mountinfo_bytes
    roots = {os.fsencode(os.path.realpath(pinned.path))}
    try:
        fd_path = os.readlink(f"/proc/self/fd/{pinned.fd}")
        if fd_path.startswith("/") and not fd_path.endswith(" (deleted)"):
            roots.add(os.fsencode(fd_path))
    except OSError:
        pass
    prefixes = [r.rstrip(b"/") + b"/" for r in roots]
    for mnt_id, _parent_id, mnt_point, _fstype in parse_mountinfo_bytes(raw):
        if any(mnt_point.startswith(p) for p in prefixes):
            raise SafetyError(
                f"refusing teardown: mount point (mnt_id={mnt_id}) exists inside pinned run_dir"
            )
        if mnt_point in roots and mnt_id != pinned.mnt_id:
            raise SafetyError(
                f"refusing teardown: pinned run_dir mount id changed ({pinned.mnt_id} -> {mnt_id})"
            )


def _rmtree_confined_fd(dir_fd: int, expected_dev: int, expected_mnt_id: int) -> None:
    """Recursively unlink contents of `dir_fd` without following symlinks or crossing mounts."""
    os.lseek(dir_fd, 0, os.SEEK_SET)
    for name in os.listdir(dir_fd):
        st = os.lstat(name, dir_fd=dir_fd)
        if stat.S_ISDIR(st.st_mode):
            if st.st_dev != expected_dev:
                raise SafetyError(f"refusing teardown across device boundary at {name!r}")
            try:
                child_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise SafetyError(f"refusing symlink/non-dir swap during teardown at {name!r}") from e
                raise
            try:
                cst = os.fstat(child_fd)
                if cst.st_dev != expected_dev or cst.st_ino != st.st_ino:
                    raise SafetyError(f"refusing teardown: directory identity/device changed at {name!r}")
                cmnt = fd_mount_id(child_fd)
                if cmnt != expected_mnt_id:
                    raise SafetyError(
                        f"refusing teardown across mount boundary at {name!r} ({expected_mnt_id} -> {cmnt})"
                    )
                _rmtree_confined_fd(child_fd, expected_dev, expected_mnt_id)
            finally:
                os.close(child_fd)
            os.rmdir(name, dir_fd=dir_fd)
        else:
            os.unlink(name, dir_fd=dir_fd)


def remove_pinned_tree(pinned: PinnedDir, mountinfo_bytes: bytes | None = None) -> None:
    """Safely delete a pinned directory tree: raw-bytes mountinfo check, no mount crossings, no ignore_errors."""
    if pinned.closed:
        raise SafetyError("pinned run_dir FD is already closed")
    st_now = os.fstat(pinned.fd)
    mnt_now = fd_mount_id(pinned.fd)
    if (st_now.st_dev, st_now.st_ino, mnt_now) != (pinned.st_dev, pinned.st_ino, pinned.mnt_id):
        raise SafetyError("refusing teardown: pinned run_dir (st_dev, st_ino, mnt_id) changed")
    _check_no_mounts_under_pinned(pinned, mountinfo_bytes)
    owns_parent_fd = False
    if pinned.parent_fd is not None:
        parent_fd = pinned.parent_fd
        par_st = os.fstat(parent_fd)
        if (par_st.st_dev, par_st.st_ino) != (pinned.parent_st_dev, pinned.parent_st_ino):
            raise SafetyError("refusing teardown: pinned parent directory identity changed")
    else:
        parent_fd = os.open(pinned.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        owns_parent_fd = True
    try:
        pst_before = os.lstat(pinned.path.name, dir_fd=parent_fd)
        if (pst_before.st_dev, pst_before.st_ino) != (pinned.st_dev, pinned.st_ino):
            raise SafetyError("refusing teardown: run_dir parent entry no longer matches pinned inode")
        _rmtree_confined_fd(pinned.fd, pinned.st_dev, pinned.mnt_id)
        pst = os.lstat(pinned.path.name, dir_fd=parent_fd)
        if (pst.st_dev, pst.st_ino) != (pinned.st_dev, pinned.st_ino):
            raise SafetyError("refusing teardown: run_dir parent entry no longer matches pinned inode")
        try:
            os.close(pinned.fd)
        except OSError:
            pass
        os.rmdir(pinned.path.name, dir_fd=parent_fd)
        if pinned.parent_fd is not None:
            try:
                os.close(pinned.parent_fd)
            except OSError:
                pass
            pinned.parent_fd = None
        pinned.closed = True
    finally:
        if owns_parent_fd:
            os.close(parent_fd)


def _open_confined_dir(path: pathlib.Path, pinned_root: PinnedDir | None = None) -> int:
    """Open directory `path` with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW`, confined inside `pinned_root` if given."""
    if pinned_root is not None:
        try:
            rel = path.relative_to(pinned_root.path)
        except ValueError as e:
            raise SafetyError(f"path {path} escapes pinned run directory") from e
        cur_fd = os.dup(pinned_root.fd)
        try:
            for part in rel.parts:
                if part in ("", "."):
                    continue
                if part == "..":
                    raise SafetyError(f"path {path} contains parent traversal")
                try:
                    nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
                except OSError as e:
                    if e.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise SafetyError(f"refusing symlink/non-dir component {part!r} under pinned run_dir") from e
                    raise
                os.close(cur_fd)
                cur_fd = nxt
                st = os.fstat(cur_fd)
                if st.st_dev != pinned_root.st_dev or fd_mount_id(cur_fd) != pinned_root.mnt_id:
                    raise SafetyError(f"refusing mount/device crossing at {part!r} under pinned run_dir")
            return cur_fd
        except Exception:
            os.close(cur_fd)
            raise
    try:
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            raise SafetyError(f"refusing symlink/non-dir WAL directory {path}") from e
        raise


def _open_confined_regular(
    path: pathlib.Path, flags: int, pinned_root: PinnedDir | None = None, mode: int = 0o600
) -> int:
    """Open regular file `path` with `flags|O_NOFOLLOW` confined to its parent dir and `pinned_root`."""
    dir_fd = _open_confined_dir(path.parent, pinned_root)
    try:
        dir_st = os.fstat(dir_fd)
        try:
            fd = os.open(path.name, flags | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=dir_fd)
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise SafetyError(f"refusing symlink file: {path.name}") from e
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise SafetyError(f"refusing non-regular file: {path.name}")
            if st.st_dev != dir_st.st_dev:
                raise SafetyError(f"refusing cross-device file: {path.name}")
            if pinned_root is not None:
                if st.st_dev != pinned_root.st_dev or fd_mount_id(fd) != pinned_root.mnt_id:
                    raise SafetyError(f"refusing file outside pinned run_dir mount: {path.name}")
            return fd
        except Exception:
            os.close(fd)
            raise
    finally:
        os.close(dir_fd)


def mkdir_confined(path: pathlib.Path, pinned_root: PinnedDir, mode: int = 0o700) -> tuple[int, int]:
    """`mkdirat` every missing component of `path` relative to the pinned run-dir FD (R3 P1-4).

    Never resolves the run dir by pathname; refuses symlinks, `..`, and device/mount
    crossings. Returns the `(st_dev, st_ino)` identity of the final directory.
    """
    try:
        rel = path.relative_to(pinned_root.path)
    except ValueError as e:
        raise SafetyError(f"path {path} escapes pinned run directory") from e
    cur_fd = os.dup(pinned_root.fd)
    try:
        for part in rel.parts:
            if part in ("", "."):
                continue
            if part == "..":
                raise SafetyError(f"path {path} contains parent traversal")
            try:
                os.mkdir(part, mode, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise SafetyError(f"refusing symlink/non-dir component {part!r} under pinned run_dir") from e
                raise
            os.close(cur_fd)
            cur_fd = nxt
            st = os.fstat(cur_fd)
            if st.st_dev != pinned_root.st_dev or fd_mount_id(cur_fd) != pinned_root.mnt_id:
                raise SafetyError(f"refusing mount/device crossing at {part!r} under pinned run_dir")
        st = os.fstat(cur_fd)
        return st.st_dev, st.st_ino
    finally:
        os.close(cur_fd)


def verify_pinned_path(
    pinned: PinnedDir, sub: pathlib.Path | None = None, expect_sub: PinnedDir | None = None
) -> None:
    """Refuse unless the pinned run dir (and `sub` under it) still resolve BY PATHNAME to the pinned inodes.

    Called right before a pathname is handed to a child process (R3 P1-4): a run
    dir renamed away and replaced by a decoy can no longer redirect server writes.
    R4 P1-6: with `expect_sub` (the creation-time pin of `sub`), the entry reached
    via the pinned parent chain AND the pathname must both be that EXACT
    `(st_dev, st_ino, mnt_id)`: a swapped-in replacement directory is refused.
    """
    if pinned.closed:
        raise SafetyError("pinned run_dir FD is already closed")
    st_fd = os.fstat(pinned.fd)
    if (st_fd.st_dev, st_fd.st_ino) != (pinned.st_dev, pinned.st_ino) or fd_mount_id(pinned.fd) != pinned.mnt_id:
        raise SafetyError("pinned run_dir (st_dev, st_ino, mnt_id) changed")
    if st_fd.st_uid != os.geteuid() or (st_fd.st_mode & 0o077) != 0:
        raise SafetyError("pinned run_dir is no longer a private 0700 directory owned by the effective user")
    if pinned.parent_fd is not None:
        try:
            ent = os.lstat(pinned.path.name, dir_fd=pinned.parent_fd)
        except OSError as e:
            raise SafetyError(f"pinned run_dir entry vanished from its parent: {e}") from e
        if (ent.st_dev, ent.st_ino) != (pinned.st_dev, pinned.st_ino):
            raise SafetyError("pinned run_dir parent entry no longer matches the pinned inode")
    pairs: list[tuple[pathlib.Path, tuple[int, int]]] = [(pinned.path, (pinned.st_dev, pinned.st_ino))]
    if sub is not None:
        sub_fd = _open_confined_dir(sub, pinned)
        try:
            sst = os.fstat(sub_fd)
            sub_mnt = fd_mount_id(sub_fd)
        finally:
            os.close(sub_fd)
        if expect_sub is not None:
            if expect_sub.closed:
                raise SafetyError(f"pinned directory FD for {sub} is already closed")
            pst_fd = os.fstat(expect_sub.fd)
            want = (expect_sub.st_dev, expect_sub.st_ino, expect_sub.mnt_id)
            if (pst_fd.st_dev, pst_fd.st_ino, fd_mount_id(expect_sub.fd)) != want:
                raise SafetyError(f"pinned directory FD for {sub} changed identity")
            if (sst.st_dev, sst.st_ino, sub_mnt) != want:
                raise SafetyError(f"{sub} no longer names its creation-time (st_dev, st_ino, mnt_id) (directory swapped)")
        pairs.append((sub, (sst.st_dev, sst.st_ino)))
    for p, ident in pairs:
        try:
            pst = os.stat(p)
        except OSError as e:
            raise SafetyError(f"pathname {p} no longer resolves inside the pinned run_dir: {e}") from e
        if (pst.st_dev, pst.st_ino) != ident:
            raise SafetyError(f"pathname {p} no longer resolves to the pinned inode (run dir swapped)")


def pin_data_dir(path: pathlib.Path, pinned_root: PinnedDir) -> PinnedDir:
    """Create `path` under the pinned run dir and RETAIN its pin: open FD + creation-time identity (R4 P1-6)."""
    created = mkdir_confined(path, pinned_root)
    fd = _open_confined_dir(path, pinned_root)
    try:
        st = os.fstat(fd)
        mnt = fd_mount_id(fd)
        if (st.st_dev, st.st_ino) != created or mnt != pinned_root.mnt_id:
            raise SafetyError(f"data directory {path.name!r} changed identity while being pinned")
        if st.st_uid != os.geteuid() or (st.st_mode & 0o077) != 0:
            raise SafetyError(f"data directory {path.name!r} is not a private 0700 directory owned by us")
        return PinnedDir(path=path, fd=fd, st_dev=st.st_dev, st_ino=st.st_ino, mnt_id=mnt)
    except BaseException:
        os.close(fd)
        raise


def read_confined_bytes(path: pathlib.Path, pinned_root: PinnedDir | None = None) -> bytes:
    """Read a regular file confined to `pinned_root` (`O_NOFOLLOW`, no pathname re-resolution of the run dir)."""
    fd = _open_confined_regular(path, os.O_RDONLY, pinned_root)
    try:
        out = bytearray()
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                return bytes(out)
            out += chunk
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# rk-wal on-disk format v2 (crates/rk-wal/src/frame.rs, pinned by golden_bytes_v2)
# ---------------------------------------------------------------------------

BLOCK = 4096
FRAME_HEADER_LEN = 48
SEGMENT_HEADER_LEN = 52
MAX_FRAME_BYTES = 1 << 20
FRAME_MAGIC = b"RKWF"
SEGMENT_MAGIC = b"RKWS"
FORMAT_VERSION = 2
REC_ENTRY = 1
REC_HARDSTATE = 2
REC_CHECKPOINT = 3
RECORD_KINDS = (REC_ENTRY, REC_HARDSTATE, REC_CHECKPOINT)
SEGMENT_NAME_RE = re.compile(r"^seg-(\d{4,})\.wal$")
# Bytes of the 2-block injected frame that reach the disk (first block only).
TORN_WRITE_BYTES = BLOCK
TORN_FRAME_PAYLOAD = 2 * BLOCK - FRAME_HEADER_LEN - 4 - 64


def align_up(n: int) -> int:
    return (n + BLOCK - 1) // BLOCK * BLOCK


def encode_records(records: list[tuple[int, bytes]]) -> bytes:
    out = bytearray()
    for kind, data in records:
        if kind not in RECORD_KINDS or len(data) >= (1 << 24):
            raise ValueError(f"invalid WAL record kind={kind} len={len(data)}")
        out += struct.pack("<I", (kind << 24) | len(data))
        out += data
    return bytes(out)


def count_records(payload: bytes) -> int | None:
    """Number of well-formed typed records in `payload`, or None if malformed."""
    at, n = 0, 0
    while at < len(payload):
        if at + 4 > len(payload):
            return None
        (prefix,) = struct.unpack_from("<I", payload, at)
        kind, length = prefix >> 24, prefix & 0xFFFFFF
        if kind not in RECORD_KINDS or at + 4 + length > len(payload):
            return None
        at += 4 + length
        n += 1
    return n


def iter_records(payload: bytes) -> list[tuple[int, bytes]]:
    out, at = [], 0
    while at + 4 <= len(payload):
        (prefix,) = struct.unpack_from("<I", payload, at)
        length = prefix & 0xFFFFFF
        out.append((prefix >> 24, payload[at + 4 : at + 4 + length]))
        at += 4 + length
    return out


def encode_frame(epoch: int, seq: int, first_index: int, records: list[tuple[int, bytes]]) -> bytes:
    payload = encode_records(records)
    frame_len = align_up(FRAME_HEADER_LEN + len(payload))
    if frame_len > MAX_FRAME_BYTES:
        raise ValueError(f"frame too large ({frame_len} bytes)")
    hdr = FRAME_MAGIC + struct.pack(
        "<BBHQQQIII", FORMAT_VERSION, 0, FRAME_HEADER_LEN, epoch, seq, first_index, len(payload), len(records), frame_len
    )
    crc = crc32c(payload, crc32c(hdr))
    out = hdr + struct.pack("<I", crc) + payload
    return out + b"\x00" * (frame_len - len(out))


def encode_segment_header(epoch: int, slot: int, base_seq: int, base_index: int, segment_len: int) -> bytes:
    hdr = SEGMENT_MAGIC + struct.pack(
        "<BBHQIIQQQ", FORMAT_VERSION, 0, SEGMENT_HEADER_LEN, epoch, slot, 0, base_seq, base_index, segment_len
    )
    out = hdr + struct.pack("<I", crc32c(hdr))
    return out + b"\x00" * (BLOCK - len(out))


@dataclasses.dataclass(frozen=True)
class SegmentHeader:
    epoch: int
    slot: int
    base_seq: int
    base_index: int
    segment_len: int


@dataclasses.dataclass(frozen=True)
class FrameInfo:
    offset: int
    seq: int
    first_index: int
    record_count: int
    payload_len: int
    frame_len: int


def decode_segment_header(block: bytes) -> SegmentHeader | None:
    if len(block) < SEGMENT_HEADER_LEN or block[:4] != SEGMENT_MAGIC:
        return None
    version, _rsvd, hdr_len, epoch, slot, _r2, base_seq, base_index, seg_len = struct.unpack_from("<BBHQIIQQQ", block, 4)
    (crc,) = struct.unpack_from("<I", block, 48)
    if version != FORMAT_VERSION or hdr_len != SEGMENT_HEADER_LEN or crc != crc32c(block[:48]):
        return None
    if epoch < 1 or base_seq < 1 or base_index < 1:
        return None
    return SegmentHeader(epoch, slot, base_seq, base_index, seg_len)


def decode_frame(buf: bytes, epoch: int, seq: int, index: int) -> tuple[FrameInfo | None, str]:
    """Validate the frame at the start of `buf` exactly like `rk_wal::frame::decode_frame`.

    Returns `(info, "ok")` or `(None, reason)` with reason one of `clean-end`,
    `truncated`, `bad-magic`, `bad-version`, `bad-length`, `bad-crc`,
    `stale-epoch`, `seq-mismatch`, `index-mismatch`, `bad-records`.
    """
    if len(buf) < FRAME_HEADER_LEN:
        return None, "truncated"
    hdr = buf[:FRAME_HEADER_LEN]
    if hdr[:4] != FRAME_MAGIC:
        return None, "clean-end" if not any(hdr) else "bad-magic"
    version, flags, hdr_len, f_epoch, f_seq, f_index, plen, nrec, flen, crc = struct.unpack_from("<BBHQQQIIII", hdr, 4)
    if version != FORMAT_VERSION:
        return None, "bad-version"
    if flags != 0 or hdr_len != FRAME_HEADER_LEN or flen > MAX_FRAME_BYTES or align_up(FRAME_HEADER_LEN + plen) != flen:
        return None, "bad-length"
    if len(buf) < flen:
        return None, "truncated"
    payload = buf[FRAME_HEADER_LEN : FRAME_HEADER_LEN + plen]
    if crc != crc32c(payload, crc32c(hdr[:44])):
        return None, "bad-crc"
    if f_epoch != epoch:
        return None, "stale-epoch"
    if f_seq != seq:
        return None, "seq-mismatch"
    if f_index != index:
        return None, "index-mismatch"
    if count_records(payload) != nrec:
        return None, "bad-records"
    return FrameInfo(0, f_seq, f_index, nrec, plen, flen), "ok"


@dataclasses.dataclass
class SegmentScan:
    path: pathlib.Path
    header: SegmentHeader
    frames: list[FrameInfo]
    end_offset: int
    stop_reason: str
    next_seq: int
    next_index: int


def scan_segment(
    path: pathlib.Path,
    read_payloads: list[tuple[int, bytes]] | None = None,
    pinned_root: PinnedDir | None = None,
) -> SegmentScan | str:
    """Scan one segment via `O_RDONLY|O_NOFOLLOW`; returns SegmentScan, `"unused"`, or `"corrupt-header"`."""
    fd = _open_confined_regular(path, os.O_RDONLY, pinned_root)
    try:
        block0 = os.pread(fd, BLOCK, 0)
        hdr = decode_segment_header(block0)
        if hdr is None:
            return "unused" if not any(block0) else "corrupt-header"
        size = os.fstat(fd).st_size
        seg_len = min(hdr.segment_len, size)
        frames: list[FrameInfo] = []
        off, seq, index = BLOCK, hdr.base_seq, hdr.base_index
        reason = "segment-full"
        while off < seg_len:
            head = os.pread(fd, FRAME_HEADER_LEN, off)
            flen = BLOCK
            if len(head) == FRAME_HEADER_LEN and head[:4] == FRAME_MAGIC:
                (announced,) = struct.unpack_from("<I", head, 40)
                if 0 < announced <= MAX_FRAME_BYTES:
                    flen = announced
            buf = os.pread(fd, min(flen, seg_len - off), off)
            info, why = decode_frame(buf, hdr.epoch, seq, index)
            if info is None:
                reason = why
                break
            frames.append(dataclasses.replace(info, offset=off))
            if read_payloads is not None:
                read_payloads.extend(iter_records(buf[FRAME_HEADER_LEN : FRAME_HEADER_LEN + info.payload_len]))
            off += info.frame_len
            seq += 1
            index += info.record_count
        return SegmentScan(path, hdr, frames, off, reason, seq, index)
    finally:
        os.close(fd)


def segment_paths(wal_dir: pathlib.Path, pinned_root: PinnedDir | None = None) -> list[pathlib.Path]:
    """List regular WAL segment files in `wal_dir` without following symlinks (refuses symlink segments)."""
    wal_fd = _open_confined_dir(wal_dir, pinned_root)
    try:
        os.lseek(wal_fd, 0, os.SEEK_SET)
        out: list[pathlib.Path] = []
        for name in sorted(os.listdir(wal_fd)):
            if not SEGMENT_NAME_RE.match(name):
                continue
            st = os.lstat(name, dir_fd=wal_fd)
            if stat.S_ISLNK(st.st_mode):
                raise SafetyError(f"refusing symlink WAL segment: {name}")
            if not stat.S_ISREG(st.st_mode):
                raise SafetyError(f"refusing non-regular WAL segment: {name}")
            out.append(wal_dir / name)
        return out
    finally:
        os.close(wal_fd)


def scan_wal_dir(wal_dir: pathlib.Path, pinned_root: PinnedDir | None = None) -> dict[str, Any]:
    """Recovery-order view of a WAL dir: valid segments by epoch, chain breaks, corrupt headers."""
    scans: list[SegmentScan] = []
    corrupt: list[str] = []
    for p in segment_paths(wal_dir, pinned_root):
        s = scan_segment(p, pinned_root=pinned_root)
        if isinstance(s, SegmentScan):
            scans.append(s)
        elif s == "corrupt-header":
            corrupt.append(p.name)
    scans.sort(key=lambda s: s.header.epoch)
    breaks: list[str] = []
    for prev, cur in zip(scans, scans[1:]):
        if cur.header.epoch == prev.header.epoch:
            breaks.append(f"duplicate epoch {cur.header.epoch} in {cur.path.name}")
        elif (cur.header.base_seq, cur.header.base_index) != (prev.next_seq, prev.next_index):
            breaks.append(
                f"{cur.path.name} starts at seq={cur.header.base_seq} index={cur.header.base_index}, "
                f"previous segment {prev.path.name} ends at seq={prev.next_seq} index={prev.next_index}"
            )
    return {"segments": scans, "corrupt_headers": corrupt, "chain_breaks": breaks}


def wal_summary(wal_dir: pathlib.Path, pinned_root: PinnedDir | None = None) -> dict[str, Any]:
    v = scan_wal_dir(wal_dir, pinned_root)
    segs = v["segments"]
    return {
        "segments": [
            {
                "name": s.path.name,
                "epoch": s.header.epoch,
                "frames": len(s.frames),
                "end_offset": s.end_offset,
                "stop_reason": s.stop_reason,
                "next_index": s.next_index,
            }
            for s in segs
        ],
        "corrupt_headers": v["corrupt_headers"],
        "chain_breaks": v["chain_breaks"],
        "last_index": (segs[-1].next_index - 1) if segs else 0,
    }


def _pwrite_durable(
    path: pathlib.Path, offset: int, data: bytes, pinned_root: PinnedDir | None = None
) -> None:
    fd = _open_confined_regular(path, os.O_RDWR, pinned_root)
    try:
        if os.pwrite(fd, data, offset) != len(data):
            raise VerificationError(f"short write injecting into {path.name}")
        os.fsync(fd)
    finally:
        os.close(fd)


def _fd_sha256(fd: int) -> str:
    h = hashlib.sha256()
    off = 0
    while True:
        chunk = os.pread(fd, 1 << 20, off)
        if not chunk:
            break
        h.update(chunk)
        off += len(chunk)
    return h.hexdigest()


def file_sha256(
    path: pathlib.Path, pinned_root: PinnedDir | None = None, nofollow: bool = False
) -> str:
    if nofollow or pinned_root is not None:
        fd = _open_confined_regular(path, os.O_RDONLY, pinned_root)
        try:
            return _fd_sha256(fd)
        finally:
            os.close(fd)
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot_store_inventory(
    store_dir: pathlib.Path, pinned_root: PinnedDir | None = None
) -> dict[str, dict[str, Any]]:
    """Complete inventory + SHA-256 of all files/dirs under `store_dir` (WAL + checkpoints), `O_NOFOLLOW`."""
    inv: dict[str, dict[str, Any]] = {}
    root_fd = _open_confined_dir(store_dir, pinned_root)

    def _walk(dir_fd: int, rel_prefix: str) -> None:
        dir_st = os.fstat(dir_fd)
        os.lseek(dir_fd, 0, os.SEEK_SET)
        for name in sorted(os.listdir(dir_fd)):
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            st = os.lstat(name, dir_fd=dir_fd)
            if stat.S_ISLNK(st.st_mode):
                raise SafetyError(f"refusing symlink inside store directory: {rel}")
            if stat.S_ISDIR(st.st_mode):
                inv[rel] = {"type": "dir"}
                child_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
                try:
                    cst = os.fstat(child_fd)
                    if cst.st_dev != dir_st.st_dev:
                        raise SafetyError(f"refusing mount crossing in store directory: {rel}")
                    if pinned_root is not None and fd_mount_id(child_fd) != pinned_root.mnt_id:
                        raise SafetyError(f"refusing mount crossing in store directory: {rel}")
                    _walk(child_fd, rel)
                finally:
                    os.close(child_fd)
            elif stat.S_ISREG(st.st_mode):
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode) or fst.st_dev != dir_st.st_dev:
                        raise SafetyError(f"refusing non-regular/cross-device store file: {rel}")
                    inv[rel] = {"type": "file", "size": fst.st_size, "sha256": _fd_sha256(fd)}
                finally:
                    os.close(fd)
            else:
                inv[rel] = {"type": "other", "mode": oct(stat.S_IFMT(st.st_mode))}

    try:
        _walk(root_fd, "")
    finally:
        os.close(root_fd)
    return inv


def diff_inventories(
    before: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]]
) -> dict[str, list[str]]:
    """Return added, removed, and modified entries between two store inventories."""
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    modified = sorted(k for k in (set(before) & set(after)) if before[k] != after[k])
    return {"added": added, "removed": removed, "modified": modified}


def inject_torn_tail(wal_dir: pathlib.Path, pinned_root: PinnedDir | None = None) -> dict[str, Any]:
    """Write the first block of a valid-looking 2-block frame after the active segment's last frame.

    The frame header (epoch, seq, first_index, lengths, CRC) is exactly what the
    writer would have produced for the next record, so recovery sees a frame torn
    mid-write (`bad-crc`), not garbage. File length is never changed.
    """
    view = scan_wal_dir(wal_dir, pinned_root)
    segs: list[SegmentScan] = view["segments"]
    if not segs:
        raise VerificationError(f"torn-tail: no activated WAL segment under {wal_dir}")
    active = segs[-1]
    frame = encode_frame(
        active.header.epoch,
        active.next_seq,
        active.next_index,
        [(REC_ENTRY, hashlib.sha256(b"rk-torn-tail").digest() * (TORN_FRAME_PAYLOAD // 32))],
    )
    if len(frame) != 2 * BLOCK:
        raise VerificationError(f"torn-tail: expected a 2-block frame, built {len(frame)} bytes")
    torn = frame[:TORN_WRITE_BYTES]
    fd = _open_confined_regular(active.path, os.O_RDWR, pinned_root)
    try:
        size_before = os.fstat(fd).st_size
        limit = min(active.header.segment_len, size_before)
        if active.end_offset + len(frame) > limit:
            raise VerificationError(f"torn-tail: no room after last frame in {active.path.name}")
        if os.pwrite(fd, torn, active.end_offset) != len(torn):
            raise VerificationError(f"short write injecting into {active.path.name}")
        os.fsync(fd)
        size_after = os.fstat(fd).st_size
    finally:
        os.close(fd)
    rescan = scan_segment(active.path, pinned_root=pinned_root)
    if size_after != size_before:
        raise VerificationError("torn-tail: injection changed the segment length")
    if not isinstance(rescan, SegmentScan) or rescan.end_offset != active.end_offset or rescan.stop_reason != "bad-crc":
        raise VerificationError(f"torn-tail: injected frame was not detected as torn ({rescan!r})")
    return {
        "segment": active.path.name,
        "epoch": active.header.epoch,
        "offset": active.end_offset,
        "frame_len": len(frame),
        "written_bytes": len(torn),
        "frames_before": len(active.frames),
        "last_valid_index": active.next_index - 1,
        "detected_as": rescan.stop_reason,
    }


def inject_midfile_corruption(
    wal_dir: pathlib.Path, target: str = "older-segment", pinned_root: PinnedDir | None = None
) -> dict[str, Any]:
    """Flip one CRC-covered payload byte of a frame that has valid frames after it."""
    view = scan_wal_dir(wal_dir, pinned_root)
    segs: list[SegmentScan] = view["segments"]
    if view["chain_breaks"] or view["corrupt_headers"]:
        raise VerificationError(f"midfile: WAL already damaged before injection: {view['chain_breaks']}")
    older = [(s, f) for s in segs[:-1] for f in s.frames]
    active = [(s, f) for s in segs[-1:] for f in s.frames[:-1]]
    if target == "older-segment" and older:
        candidates, chosen_target = older, "older-segment"
    elif active:
        candidates, chosen_target = active, "active-segment"
    elif older:
        candidates, chosen_target = older, "older-segment"
    else:
        raise VerificationError("midfile: need at least one frame followed by another valid frame")
    seg, frame = candidates[len(candidates) // 2]
    if frame.payload_len > 0:
        offset = frame.offset + FRAME_HEADER_LEN + frame.payload_len // 2
    else:
        offset = frame.offset + 44  # the CRC field itself
    fd = _open_confined_regular(seg.path, os.O_RDWR, pinned_root)
    try:
        old = os.pread(fd, 1, offset)
        if len(old) != 1:
            raise VerificationError(f"midfile: short read at {seg.path.name}@{offset}")
        if os.pwrite(fd, bytes([old[0] ^ 0xFF]), offset) != 1:
            raise VerificationError(f"short write injecting into {seg.path.name}")
        os.fsync(fd)
        seg_sha = _fd_sha256(fd)
    finally:
        os.close(fd)
    rescan = scan_segment(seg.path, pinned_root=pinned_root)
    if not isinstance(rescan, SegmentScan) or rescan.end_offset != frame.offset or rescan.stop_reason != "bad-crc":
        raise VerificationError(f"midfile: corrupted frame still validates ({rescan!r})")
    later_frames = sum(1 for f in seg.frames if f.offset > frame.offset)
    later_segments = sum(1 for s in segs if s.header.epoch > seg.header.epoch)
    return {
        "target": chosen_target,
        "segment": seg.path.name,
        "frame_offset": frame.offset,
        "byte_offset": offset,
        "frame_first_index": frame.first_index,
        "later_frames_in_segment": later_frames,
        "later_segments": later_segments,
        "segment_sha256_after_injection": seg_sha,
    }


# ---------------------------------------------------------------------------
# Kubernetes objects, digests, resourceVersions (P1-5)
# ---------------------------------------------------------------------------

# kind -> (API prefix, resource, apiVersion)
KINDS: dict[str, tuple[str, str, str]] = {
    "ConfigMap": ("/api/v1", "configmaps", "v1"),
    "Secret": ("/api/v1", "secrets", "v1"),
    "Lease": ("/apis/coordination.k8s.io/v1", "leases", "coordination.k8s.io/v1"),
    "Deployment": ("/apis/apps/v1", "deployments", "apps/v1"),
}


def collection_path(kind: str, ns: str) -> str:
    prefix, resource, _ = KINDS[kind]
    return f"{prefix}/namespaces/{ns}/{resource}"


def object_path(kind: str, ns: str, name: str) -> str:
    return f"{collection_path(kind, ns)}/{name}"


def object_key(kind: str, ns: str, name: str) -> str:
    return f"{kind}/{ns}/{name}"


def split_key(key: str) -> tuple[str, str, str]:
    kind, ns, name = key.split("/", 2)
    return kind, ns, name


MAX_RV_DIGITS = 19
MAX_RV = (1 << 63) - 1


def strict_rv(value: Any) -> int | None:
    """Decimal resourceVersion as int, or None (R3 P1-6).

    `str.isdigit()` alone accepts Unicode digits such as superscript `"²"` that
    `int()` then rejects with ValueError (which a transport handler could swallow);
    only bounded plain ASCII `0-9` strings parse here.
    """
    if (
        not isinstance(value, str)
        or not 0 < len(value) <= MAX_RV_DIGITS
        or not value.isascii()
        or not value.isdigit()
    ):
        return None
    rv = int(value)
    return rv if rv <= MAX_RV else None


def parse_rv(value: Any) -> int:
    """resourceVersions must be decimal for ordering checks (RustKube MVCC revisions are)."""
    rv = strict_rv(value)
    if rv is None:
        raise VerificationError(f"non-numeric resourceVersion {value!r}")
    return rv


def build_object(kind: str, ns: str, name: str, gen: int, rng: random.Random) -> dict[str, Any]:
    payload = f"{name}:{gen}:{rng.getrandbits(64):016x}"
    meta = {"name": name, "namespace": ns, "annotations": {PAYLOAD_ANNOTATION: payload}, "labels": {"app": name}}
    _, _, api_version = KINDS[kind]
    obj: dict[str, Any] = {"apiVersion": api_version, "kind": kind, "metadata": meta}
    if kind == "ConfigMap":
        obj["data"] = {"payload": payload, "gen": str(gen)}
    elif kind == "Secret":
        obj["type"] = "Opaque"
        obj["data"] = {"payload": base64.b64encode(payload.encode()).decode()}
    elif kind == "Lease":
        obj["spec"] = {"holderIdentity": payload, "leaseDurationSeconds": 15 + gen % 30}
    elif kind == "Deployment":
        obj["spec"] = {
            "replicas": 0,
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {"containers": [{"name": "c", "image": "registry.invalid/crash-powerloss:1"}]},
            },
        }
    else:
        raise ValueError(f"unsupported kind {kind}")
    return obj


def content_digest(kind: str, obj: dict[str, Any]) -> str:
    """sha256 over ALL harness-supplied application fields (ignoring server-defaulted/controller fields)."""
    meta = obj.get("metadata") or {}
    labels = meta.get("labels") or {}
    annotations = meta.get("annotations") or {}
    owned: dict[str, Any] = {
        "name": meta.get("name"),
        "namespace": meta.get("namespace"),
        "labels": {k: labels.get(k) for k in HARNESS_LABEL_KEYS},
        "payload": annotations.get(PAYLOAD_ANNOTATION),
    }
    if kind == "ConfigMap":
        owned["data"] = obj.get("data") or {}
    elif kind == "Secret":
        owned["type"] = obj.get("type")
        owned["data"] = obj.get("data") or {}
    elif kind == "Lease":
        spec = obj.get("spec") or {}
        owned["spec"] = {k: spec.get(k) for k in ("holderIdentity", "leaseDurationSeconds")}
    elif kind == "Deployment":
        spec = obj.get("spec") or {}
        sel = spec.get("selector") or {}
        tmpl = spec.get("template") or {}
        tmpl_meta = tmpl.get("metadata") or {}
        tmpl_labels = tmpl_meta.get("labels") or {}
        tmpl_spec = tmpl.get("spec") or {}
        containers = tmpl_spec.get("containers") or []
        owned["spec"] = {
            "replicas": spec.get("replicas"),
            "selector": {
                "matchLabels": sel.get("matchLabels"),
                "matchExpressions": sel.get("matchExpressions"),
            },
            "template": {
                "labels": {k: tmpl_labels.get(k) for k in HARNESS_LABEL_KEYS},
                "containers": [
                    {"name": c.get("name"), "image": c.get("image")}
                    for c in containers
                    if isinstance(c, dict)
                ],
            },
        }
    canon = json.dumps(owned, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canon).hexdigest()


def verify_server_identity(version: Any) -> dict[str, Any]:
    if not isinstance(version, dict):
        raise SafetyError(f"/version did not return an object: {version!r}")
    for field, want in EXPECTED_IDENTITY.items():
        if version.get(field) != want:
            raise SafetyError(
                f"refusing non-RustKube server: /version {field}={version.get(field)!r} (expected {want!r})"
            )
    return {k: version.get(k) for k in ("gitVersion", "gitCommit", "compiler", "platform")}


# ---------------------------------------------------------------------------
# fsync'd oracle ledger of write intents and acknowledgements (P1-4)
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Ack:
    kind: str
    ns: str
    name: str
    uid: str
    rv: int
    digest: str
    gen: int
    cycle: int
    via: str = "response"


@dataclasses.dataclass
class Intent:
    op: str
    digest: str
    gen: int
    base_rv: int


@dataclasses.dataclass(frozen=True)
class RequiredWatchEvent:
    """One acknowledged pre-crash write a resumed watch must replay EXACTLY (R4 P1-10)."""

    type: str
    kind: str
    api_version: str
    ns: str
    name: str
    uid: str
    rv: int
    digest: str


def watch_event_mismatch(ev: Any, req: RequiredWatchEvent) -> str | None:
    """Name of the first field in which watch event `ev` differs from `req`, or None on an exact match.

    R4 P1-10: event type (`ADDED` vs `MODIFIED` never conflated), `object.kind`,
    `object.apiVersion`, `metadata.namespace`/`name`/`uid`/`resourceVersion`, and
    the full application payload digest are ALL compared.
    """
    if not isinstance(ev, dict):
        return "event"
    obj = ev.get("object")
    if not isinstance(obj, dict):
        return "object"
    meta = obj.get("metadata")
    if not isinstance(meta, dict):
        return "metadata"
    if ev.get("type") != req.type:
        return "type"
    if obj.get("kind") != req.kind:
        return "kind"
    if obj.get("apiVersion") != req.api_version:
        return "apiVersion"
    if meta.get("namespace") != req.ns:
        return "namespace"
    if meta.get("name") != req.name:
        return "name"
    if meta.get("uid") != req.uid:
        return "uid"
    if strict_rv(meta.get("resourceVersion")) != req.rv:
        return "resourceVersion"
    if content_digest(req.kind, obj) != req.digest:
        return "payload"
    return None


class OracleLedger:
    """Append-only JSON-lines ledger; every record is written in full + fsync'd BEFORE in-memory mutation.

    `acked[key]` is the latest acknowledged state per key; `pending[key]` is a
    write sent but not (yet) acknowledged — it may or may not be durable.
    """

    def __init__(self, path: pathlib.Path | None, pinned_root: PinnedDir | None = None) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._fd: int | None = None
        # R4 P1-7: creation-time `(st_dev, st_ino, mnt_id)` of the ledger inode.
        self.ident: tuple[int, int, int] | None = None
        if path is not None:
            # O_RDWR: recovery re-reads the oracle through THIS pinned FD (never by pathname);
            # O_EXCL: the ledger is always a fresh inode, never a pre-planted file.
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_APPEND
            try:
                if pinned_root is not None:
                    # R3 P1-4: created relative to the pinned run-dir FD, never by pathname.
                    self._fd = _open_confined_regular(path, flags, pinned_root, 0o600)
                else:
                    self._fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                st = os.fstat(self._fd)
                self.ident = (st.st_dev, st.st_ino, fd_mount_id(self._fd))
            except (OSError, SafetyError) as e:
                if self._fd is not None:
                    os.close(self._fd)
                    self._fd = None
                raise LedgerIOError(f"failed to open ledger {path.name}: {type(e).__name__}: {e}") from e
        self.acked: dict[str, Ack] = {}
        # Every acknowledgement in ledger order (R3 P1-8: watch-resume history oracle).
        self.ack_history: list[Ack] = []
        self.pending: dict[str, Intent] = {}
        self.gens: dict[str, int] = {}
        self.max_acked_rv = 0
        self.total_acks = 0
        self.ack_rv_regressions: list[dict[str, Any]] = []
        self.ack_uid_changes: list[dict[str, Any]] = []

    def close(self) -> None:
        with self._lock:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None

    def _check_pinned_identity(self, fd: int, *, check_mount: bool) -> None:
        """Fail closed unless `fd` is still the creation-time ledger inode and still linked (R4 P1-7)."""
        if self.ident is None:
            raise LedgerIOError("ledger has no pinned creation-time identity")
        try:
            st = os.fstat(fd)
            mnt = fd_mount_id(fd) if check_mount else self.ident[2]
        except (OSError, SafetyError) as e:
            raise LedgerIOError(f"ledger identity check failed: {type(e).__name__}: {e}") from e
        if (st.st_dev, st.st_ino, mnt) != self.ident:
            raise LedgerIOError("ledger FD no longer refers to the creation-time (st_dev, st_ino, mnt_id)")
        if st.st_nlink <= 0:
            raise LedgerIOError("ledger inode was unlinked/replaced (st_nlink == 0): recovery oracle lost")

    def _append(self, rec: dict[str, Any]) -> None:
        if self._fd is None:
            return
        self._check_pinned_identity(self._fd, check_mount=False)
        line = (json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n").encode()
        try:
            written = os.write(self._fd, line)
            if written != len(line):
                raise LedgerIOError(f"short ledger write: {written}/{len(line)} bytes")
            os.fsync(self._fd)
        except OSError as e:
            raise LedgerIOError(f"ledger write/fsync failed: {type(e).__name__} (errno={e.errno})") from e

    def next_gen(self, key: str) -> int:
        with self._lock:
            g = self.gens.get(key, 0) + 1
            self.gens[key] = g
            return g

    def record_intent(self, key: str, op: str, digest: str, gen: int, base_rv: int, cycle: int) -> None:
        with self._lock:
            self._append({"t": "intent", "key": key, "op": op, "digest": digest, "gen": gen, "base_rv": base_rv, "cycle": cycle})
            self._apply_intent(key, Intent(op, digest, gen, base_rv))

    def _apply_intent(self, key: str, it: Intent) -> None:
        self.pending[key] = it
        self.gens[key] = max(self.gens.get(key, 0), it.gen)

    def record_ack(self, key: str, ack: Ack) -> None:
        with self._lock:
            self._append({"t": "ack", "key": key, **dataclasses.asdict(ack)})
            self._apply_ack(key, ack)

    def _apply_ack(self, key: str, ack: Ack) -> None:
        prev = self.acked.get(key)
        if prev is not None:
            if ack.rv < prev.rv or (ack.via == "response" and ack.rv <= prev.rv):
                self.ack_rv_regressions.append({"key": key, "previous_rv": prev.rv, "rv": ack.rv})
            if ack.uid != prev.uid:
                self.ack_uid_changes.append({"key": key, "previous_uid": prev.uid, "uid": ack.uid})
        self.acked[key] = ack
        self.ack_history.append(ack)
        self.pending.pop(key, None)
        self.gens[key] = max(self.gens.get(key, 0), ack.gen)
        self.max_acked_rv = max(self.max_acked_rv, ack.rv)
        self.total_acks += 1

    def record_clear(self, key: str, reason: str) -> None:
        with self._lock:
            self._append({"t": "clear", "key": key, "reason": reason})
            self.pending.pop(key, None)

    def record_event(self, event: str, **fields: Any) -> None:
        with self._lock:
            self._append({"t": event, "acked_keys": len(self.acked), "total_acks": self.total_acks, **fields})

    def try_kill_boundary(
        self,
        cycle: int,
        get_inflight: Callable[[], int],
        kill_fn: Callable[[], Any],
        require_inflight: bool = False,
    ) -> tuple[int, bool]:
        """Hold ledger lock across fsync'ing the kill boundary and firing `kill_fn`.

        Verifies in-flight count BOTH before ledger fsync and at the exact `kill_fn`
        dispatch boundary. If `require_inflight` is True and in-flight drops to 0
        before signal dispatch, returns `(0, False)` without firing `kill_fn` so the
        caller retries under real load. Returns the dispatch-verified in-flight count.
        """
        with self._lock:
            inflight_pre_fsync = int(get_inflight())
            if require_inflight and inflight_pre_fsync <= 0:
                return 0, False
            self._append({
                "t": "kill",
                "cycle": cycle,
                "inflight": inflight_pre_fsync,
                "acked_keys": len(self.acked),
                "total_acks": self.total_acks,
            })
            inflight_at_dispatch = int(get_inflight())
            if require_inflight and inflight_at_dispatch <= 0:
                # R3 P2: the durable "kill" record above never became a real SIGKILL.
                self._append({"t": "kill-skipped", "cycle": cycle, "reason": "inflight-drained-before-dispatch"})
                return 0, False
            kill_result = kill_fn()
            inflight_post_dispatch = int(get_inflight())
            if isinstance(kill_result, int) and not isinstance(kill_result, bool):
                verified_inflight = kill_result
            else:
                verified_inflight = min(inflight_at_dispatch, inflight_post_dispatch)
            return verified_inflight, True

    def record_kill_boundary(
        self, cycle: int, get_inflight: Callable[[], int], kill_fn: Callable[[], Any]
    ) -> tuple[int, bool]:
        """Hold ledger lock across fsync'ing the kill boundary and firing `kill_fn`."""
        return self.try_kill_boundary(cycle, get_inflight, kill_fn, require_inflight=False)

    def snapshot(self) -> tuple[dict[str, Ack], dict[str, Intent]]:
        with self._lock:
            return dict(self.acked), dict(self.pending)

    def acks_after(self, kind: str, ns: str, after_rv: int) -> list["RequiredWatchEvent"]:
        """Distinct acknowledged writes of `kind` in `ns` with `rv > after_rv` as exact watch events, by rv.

        R4 P1-10: each carries the exact event type (`ADDED` for the first ack of a
        `(key, uid)` = a create, `MODIFIED` for every later ack = an update), kind,
        apiVersion, namespace, name, uid, resourceVersion, and content digest.
        """
        api_version = KINDS[kind][2]
        out: dict[tuple[str, int], RequiredWatchEvent] = {}
        with self._lock:
            seen_objects: set[tuple[str, str]] = set()
            for a in self.ack_history:
                if a.kind != kind or a.ns != ns:
                    continue
                ev_type = "MODIFIED" if (a.name, a.uid) in seen_objects else "ADDED"
                seen_objects.add((a.name, a.uid))
                if a.rv > after_rv and (a.name, a.rv) not in out:
                    out[(a.name, a.rv)] = RequiredWatchEvent(ev_type, kind, api_version, ns, a.name, a.uid, a.rv, a.digest)
        return sorted(out.values(), key=lambda r: (r.rv, r.name))

    @classmethod
    def _parse(cls, data: bytes) -> "OracleLedger":
        led = cls(None)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as e:
            raise LedgerIOError("ledger is not valid UTF-8") from e
        for lineno, line in enumerate(text.splitlines(keepends=True), 1):
            if not line.endswith("\n"):
                raise LedgerIOError(f"truncated ledger record at line {lineno}")
            try:
                rec = json.loads(line)
            except ValueError as e:
                raise LedgerIOError(f"corrupt ledger JSON at line {lineno}") from e
            if not isinstance(rec, dict):
                raise LedgerIOError(f"non-object ledger record at line {lineno}")
            t, key = rec.get("t"), rec.get("key")
            if t == "intent":
                led._apply_intent(key, Intent(rec["op"], rec["digest"], rec["gen"], rec["base_rv"]))
            elif t == "ack":
                fields = {f.name: rec[f.name] for f in dataclasses.fields(Ack)}
                led._apply_ack(key, Ack(**fields))
            elif t == "clear":
                led.pending.pop(key, None)
        return led

    @classmethod
    def load(cls, path: pathlib.Path, pinned_root: PinnedDir | None = None) -> "OracleLedger":
        """Rebuild state from a persisted ledger file on disk (read-only: the result does not append)."""
        try:
            data = read_confined_bytes(path, pinned_root)
        except OSError as e:
            raise LedgerIOError(f"failed to open ledger for reload: {type(e).__name__} (errno={e.errno})") from e
        return cls._parse(data)

    def reload_from_disk(self) -> "OracleLedger":
        """Re-read the persisted oracle through the PINNED ledger FD from offset 0 (R4 P1-7).

        Never reopens by pathname: an unlinked, renamed-over, or swapped ledger
        (identity or `st_nlink` mismatch) fails closed with `LedgerIOError` instead
        of silently checking an empty replacement.
        """
        with self._lock:
            if self._fd is None:
                raise LedgerIOError("ledger FD already closed: cannot re-read the pinned recovery oracle")
            self._check_pinned_identity(self._fd, check_mount=True)
            chunks: list[bytes] = []
            off = 0
            try:
                while True:
                    chunk = os.pread(self._fd, 1 << 20, off)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    off += len(chunk)
            except OSError as e:
                raise LedgerIOError(f"failed reading ledger: {type(e).__name__} (errno={e.errno})") from e
            self._check_pinned_identity(self._fd, check_mount=True)
        return self._parse(b"".join(chunks))


# ---------------------------------------------------------------------------
# Recovery verdicts & response validation (pure; unit-tested)
# ---------------------------------------------------------------------------

VERDICT_OK = "ok"
VERDICT_ADOPTED = "adopted-pending"
VERDICT_NOT_APPLIED = "pending-not-applied"
VERDICT_LOST = "lost"
VERDICT_UID = "uid-mismatch"
VERDICT_RV_REGRESSION = "rv-regression"
VERDICT_CONTENT = "content-mismatch"
VERDICT_STATUS = "unexpected-status"
VIOLATIONS = frozenset({VERDICT_LOST, VERDICT_UID, VERDICT_RV_REGRESSION, VERDICT_CONTENT, VERDICT_STATUS})


def validate_write_response(
    kind: str,
    method: str,
    expected_uid: str | None,
    base_rv: int,
    expected_digest: str,
    obj: Any,
    expected_name: str | None = None,
    expected_ns: str | None = None,
) -> tuple[str | None, dict[str, Any]]:
    """Validate an HTTP 2xx write response BEFORE recording it in the oracle ledger (P1-6, R2-5)."""
    if not isinstance(obj, dict):
        return "ack-malformed-body", {"method": method, "body_type": type(obj).__name__}
    meta = obj.get("metadata")
    if not isinstance(meta, dict):
        return "ack-malformed-body", {"method": method, "reason": "missing-metadata"}
    name = meta.get("name")
    if not isinstance(name, str) or not name:
        return "ack-missing-name", {"method": method}
    if expected_name is not None and name != expected_name:
        return "ack-name-mismatch", {"method": method, "expected_name": expected_name, "got_name": name}
    if expected_ns is not None and meta.get("namespace") != expected_ns:
        return "ack-namespace-mismatch", {
            "method": method,
            "expected_namespace": expected_ns,
            "got_namespace": meta.get("namespace"),
        }
    uid = meta.get("uid")
    if not isinstance(uid, str) or not uid:
        return "ack-missing-uid", {"method": method}
    raw_rv = meta.get("resourceVersion")
    rv_or_none = strict_rv(raw_rv)
    if rv_or_none is None:
        return "ack-invalid-rv", {"method": method, "uid": uid, "got_rv": str(raw_rv)[:40]}
    rv = rv_or_none
    got = content_digest(kind, obj)
    if got != expected_digest:
        return "ack-content-mismatch", {"method": method, "uid": uid, "rv": rv, "expected_digest": expected_digest, "got_digest": got}
    if method == "PUT":
        if expected_uid is not None and uid != expected_uid:
            return "ack-uid-mismatch", {"method": method, "expected_uid": expected_uid, "got_uid": uid, "rv": rv}
        if rv <= base_rv:
            return "ack-rv-nonincreasing", {"method": method, "uid": uid, "base_rv": base_rv, "got_rv": rv}
    elif method == "POST":
        if rv <= 0:
            return "ack-rv-nonincreasing", {"method": method, "uid": uid, "base_rv": 0, "got_rv": rv}
    return None, {"uid": uid, "rv": rv, "digest": got}


def classify_key(kind: str, acked: Ack | None, pending: Intent | None, status: int, obj: Any) -> tuple[str, dict[str, Any]]:
    """Classify one key read back from the server against the oracle."""
    if status == 404:
        if acked is not None:
            return VERDICT_LOST, {"acked_rv": acked.rv, "acked_uid": acked.uid}
        return VERDICT_NOT_APPLIED, {}
    if status != 200 or not isinstance(obj, dict):
        return VERDICT_STATUS, {"status": status}
    meta = obj.get("metadata")
    if not isinstance(meta, dict):
        return VERDICT_CONTENT, {"reason": "missing-metadata"}
    uid = meta.get("uid")
    rv = parse_rv(meta.get("resourceVersion"))
    digest = content_digest(kind, obj)
    detail = {"uid": uid, "rv": rv, "digest": digest}
    if acked is None:
        if pending is not None and digest == pending.digest:
            if not isinstance(uid, str) or not uid:
                return VERDICT_UID, {**detail, "reason": "missing-uid"}
            if rv <= 0:
                return VERDICT_RV_REGRESSION, {**detail, "reason": "non-positive-rv"}
            return VERDICT_ADOPTED, detail
        return VERDICT_CONTENT, {**detail, "pending_digest": pending.digest if pending else None}
    detail.update(acked_uid=acked.uid, acked_rv=acked.rv, acked_digest=acked.digest)
    if uid != acked.uid:
        return VERDICT_UID, detail
    if rv < acked.rv:
        return VERDICT_RV_REGRESSION, detail
    if digest == acked.digest:
        return VERDICT_OK, detail
    if pending is not None and digest == pending.digest and rv > acked.rv:
        return VERDICT_ADOPTED, detail
    return VERDICT_CONTENT, detail


def _observed_fields(status: int, obj: Any, detail: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"status": status}
    meta = obj.get("metadata") if isinstance(obj, dict) else None
    if isinstance(meta, dict):
        out["uid"] = meta.get("uid")
        out["rv"] = strict_rv(meta.get("resourceVersion"))
    if "digest" in detail:
        out["value_sha256"] = detail["digest"]
    return out


def violation_record(
    key: str, verdict: str, cycle: int, acked: Ack | None, pending: Intent | None,
    status: int, obj: Any, detail: dict[str, Any],
) -> dict[str, Any]:
    """One durability violation with the exact expected-vs-observed uid / RV / value / status."""
    expected: dict[str, Any] = {}
    if acked is not None:
        expected.update(uid=acked.uid, rv_min=acked.rv, value_sha256=acked.digest, acked_cycle=acked.cycle, status=200)
    if pending is not None:
        expected["pending_value_sha256"] = pending.digest
    return {
        "key": key,
        "verdict": verdict,
        "cycle": cycle,
        **detail,
        "expected": expected,
        "observed": _observed_fields(status, obj, detail),
    }


def format_violation(label: str, v: dict[str, Any]) -> str:
    """Single-line diagnostic naming key, cycle, verdict and expected vs observed values."""
    exp = v.get("expected") or {}
    obs = v.get("observed") or {}
    exp_s = " ".join(f"{k}={exp[k]}" for k in ("status", "uid", "rv_min", "value_sha256", "pending_value_sha256", "acked_cycle") if k in exp)
    obs_s = " ".join(f"{k}={obs[k]}" for k in ("status", "uid", "rv", "value_sha256") if k in obs)
    return (
        f"{label}: cycle {v.get('cycle')}: {v.get('verdict')} {v.get('key')}: "
        f"expected [{exp_s or 'none'}] observed [{obs_s or 'none'}]"
    )


def verify_recovered(
    ledger: OracleLedger,
    fetch: Callable[[str, str, str], tuple[int, Any]],
    cycle: int,
    pinned_root: PinnedDir | None = None,
    fail_fast: bool = False,
    label: str = "verify",
) -> dict[str, Any]:
    """Read back every key directly against the reloaded persisted ledger on disk (P1-4).

    `fail_fast=True` raises `DurabilityViolation` on the FIRST lost or divergent key
    (logged with key, cycle, expected vs observed) before any further key is read or
    any ledger state is changed; `False` collects every violation (midfile forensics).
    """
    if ledger.path is not None:
        # R4 P1-7: read through the pinned ledger FD; never reopen the oracle by pathname.
        persisted = ledger.reload_from_disk()
        acked, pending = persisted.snapshot()
    else:
        acked, pending = ledger.snapshot()
    counts: dict[str, int] = {}
    violations: list[dict[str, Any]] = []
    live: dict[str, tuple[str, int]] = {}
    for key in sorted(set(acked) | set(pending)):
        kind, ns, name = split_key(key)
        status, obj = fetch(kind, ns, name)
        a, p = acked.get(key), pending.get(key)
        verdict, detail = classify_key(kind, a, p, status, obj)
        counts[verdict] = counts.get(verdict, 0) + 1
        if verdict in VIOLATIONS:
            viol = violation_record(key, verdict, cycle, a, p, status, obj, detail)
            if fail_fast:
                log(f"DURABILITY VIOLATION (fail fast): {format_violation(label, viol)}")
                raise DurabilityViolation(label, viol)
            violations.append(viol)
            continue
        if verdict == VERDICT_ADOPTED and p is not None:
            ledger.record_ack(key, Ack(kind, ns, name, detail["uid"], detail["rv"], detail["digest"], p.gen, cycle, "read"))
        elif p is not None:
            ledger.record_clear(key, verdict)
        if verdict in (VERDICT_OK, VERDICT_ADOPTED):
            live[key] = (detail["uid"], detail["rv"])
    return {
        "checked": len(set(acked) | set(pending)),
        "verdicts": counts,
        "violations": violations,
        "live": live,
        "reloaded_from_disk": ledger.path is not None,
    }


_WAL_CONTEXT_RE = re.compile(
    r"\b(?:rk-wal|wal|segment|seg-\d+|chain[- ]?break)\b", re.IGNORECASE
)
_WAL_CORRUPT_DIAG_RE = re.compile(
    r"\b(?:corrupt\w*|bad[- ]?crc|crc(?:32c?)?[- ]?(?:mismatch|error|fail\w*|invalid)|"
    r"checksum[- ]?(?:mismatch|error|fail\w*|invalid)|chain[- ]?break|"
    r"index[- ]?regression|missing[- ]?prefix|bad[- ]?magic|bad[- ]?header)\b",
    re.IGNORECASE,
)
_UNRELATED_FATAL_RE = re.compile(
    r"\b(?:bind|listen|address already in use|eaddrinuse|permission denied|https|tls|"
    r"config(?:uration)?(?: file)?|usage|unknown (?:flag|argument|option)|invalid (?:flag|argument|option)|"
    r"certificate|kubeconfig|port)\b",
    re.IGNORECASE,
)
# Explicit log level tokens (tracing/log formats print them upper-case).
_LEVEL_NAMES = r"TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|FATAL|PANIC|CRITICAL|CRIT|EMERG"
# R5 P1-13: a log level is recognised ONLY in a supported leading log prefix, never in a
# message body. Supported: `LEVEL msg`, `[LEVEL] msg`, `<RFC3339 ts> LEVEL msg`,
# `[<ts> LEVEL target] msg` (env_logger), each optionally behind a known program-name
# prefix (`rustkube-server-single: `, `rustkube: `, `fake-rustkube: `); JSON lines use `"level"`.
_LEVEL_PREFIX_RE = re.compile(
    r"^(?:(?:rustkube-server-single|rustkube|fake-rustkube):\s+)?"
    r"\[?(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+)?"
    rf"\[?({_LEVEL_NAMES})(?=[\s:\]]|$)"
)
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def log_level(line: str) -> str | None:
    """The line's log level from its supported leading prefix (or JSON `"level"`), else None (R5 P1-13)."""
    text = _ANSI_RE.sub("", line).strip()
    if text.startswith("{"):
        try:
            rec = json.loads(text)
        except ValueError:
            rec = None
        if isinstance(rec, dict):
            lvl = rec.get("level")
            if isinstance(lvl, str) and lvl.upper() in _LEVEL_NAMES.split("|"):
                return lvl.upper()
            return None
    m = _LEVEL_PREFIX_RE.match(text)
    return m.group(1) if m is not None else None
_FATAL_LEVELS = frozenset({"ERROR", "FATAL", "PANIC", "CRITICAL", "CRIT", "EMERG"})
# Un-levelled terminating diagnostics, e.g. rustkube-server-single's `error: start single-node server: ...`.
_FATAL_PREFIX_RE = re.compile(r"^(?:[\w.\-]+:\s*)*(?:error|fatal|panic|critical)\b", re.IGNORECASE)
# Rust's un-levelled panic banner (`thread 'main' panicked at ...`).
_PANIC_BANNER_RE = re.compile(r"\bpanicked at\b")


def diagnostic_severity(line: str) -> str:
    """`"fatal"` (ERROR/FATAL/... or `error:` prefix), `"nonfatal"` (TRACE..WARN), or `"unleveled"`.

    R4 P1-8a: the line's own log level is parsed FIRST. A line explicitly marked
    TRACE/DEBUG/INFO/NOTICE/WARN(ING) is never fatal, whatever words (`panicked`,
    `fatal`, `error`) appear later in its message body.
    R5 P1-13: the level comes ONLY from a supported leading log prefix (`log_level`);
    a level word inside the message body (`startup aborted: invalid DEBUG setting`)
    never makes a line non-fatal and so never hides the terminating diagnostic.
    """
    level = log_level(line)
    if level is not None:
        return "fatal" if level in _FATAL_LEVELS else "nonfatal"
    p = _FATAL_PREFIX_RE.match(line)
    if p is not None or _PANIC_BANNER_RE.search(line):
        return "fatal"
    return "unleveled"


def is_wal_corruption_line(line: str) -> bool:
    return bool(_WAL_CONTEXT_RE.search(line) and _WAL_CORRUPT_DIAG_RE.search(line))


# UX part 1 S1 (diagnose.rs render_text): a startup error is `error: <action>: <message>` followed by indented
# `  code:  <id>`, `  cause: ...`, `  fix:   ...` lines. Those belong to the error line above them; they are not a
# later diagnostic. rc2 cpl-a2 midfile: the WAL refusal was correct but `code:  storage` became the "terminating"
# line and was rejected as non-WAL.
_STRUCTURED_TRAILER_RE = re.compile(r"^ {2}(?:code|cause|fix):\s")


def _drop_structured_trailers(raw_lines: list[str]) -> list[str]:
    """Remove `  code:` / `  cause:` / `  fix:` lines that directly follow a fatal line (or another such line)."""
    out: list[str] = []
    attached = False
    for ln in raw_lines:
        if not ln.strip():
            out.append(ln)
            continue
        if attached and _STRUCTURED_TRAILER_RE.match(ln):
            continue
        attached = diagnostic_severity(ln.strip()) == "fatal"
        out.append(ln)
    return out


def validate_wal_corruption_refusal(rc: int | None, log_text: str) -> tuple[bool, str]:
    """Require a non-signal non-zero exit whose TERMINATING diagnostic attributes the refusal to WAL corruption.

    R4 P1-8b: the terminating diagnostic is the ACTUAL LAST non-empty line that is
    not explicitly TRACE..WARN-levelled (fatal OR un-levelled). It must itself be a
    fatal-level (ERROR/FATAL/`error:`...) WAL-corruption line: any later diagnostic
    (`startup aborted: out of memory`, `bind failed`, ...) rejects the refusal, a WAL
    corruption mentioned only in a WARN/INFO line never qualifies, and any fatal or
    bind/TLS/config/CLI diagnostic with a non-WAL cause after the first WAL error
    rejects it too.
    """
    if rc is None:
        return False, "missing-exit-status"
    if rc == 0:
        return False, "exit-0"
    if rc < 0:
        return False, f"signal-death-{-rc}"
    non_wal = (False, f"non-wal-refusal-exit-{rc}")
    lines = [ln.strip() for ln in _drop_structured_trailers(log_text.splitlines()) if ln.strip()]
    sev = [diagnostic_severity(ln) for ln in lines]
    terminal_idx = [i for i, s in enumerate(sev) if s != "nonfatal"]
    if not terminal_idx:
        return non_wal
    term = terminal_idx[-1]
    if sev[term] != "fatal":
        return non_wal
    if not is_wal_corruption_line(lines[term]):
        return non_wal
    first_wal = next((i for i in range(term + 1) if sev[i] != "nonfatal" and is_wal_corruption_line(lines[i])), term)
    for ln, s in zip(lines[first_wal + 1 :], sev[first_wal + 1 :]):
        if s == "nonfatal" or is_wal_corruption_line(ln):
            continue
        if s == "fatal" or _UNRELATED_FATAL_RE.search(ln):
            return non_wal
    return True, "refused"


def midfile_verdict(outcome: str, violations: list[dict[str, Any]]) -> tuple[str, bool]:
    """Fail-closed outcome for mid-file corruption: (verdict, passed)."""
    if outcome == "refused":
        return "refused-startup", True
    if outcome != "ready":
        return f"not-ready-{outcome}", False
    kinds = {v["verdict"] for v in violations}
    if kinds & {VERDICT_CONTENT, VERDICT_UID, VERDICT_STATUS}:
        return "served-corrupt", False
    if kinds:
        return "silent-loss", False
    return "recovered-intact", True


def await_post_cursor_acks(
    ledger: "OracleLedger",
    kind: str,
    ns: str,
    cursor: int,
    timeout: float,
    abort: Callable[[], bool] = lambda: False,
) -> int:
    """Wait (bounded) until >= 1 acknowledged `kind` write with rv > `cursor` is in the ledger (R4 P1-9)."""
    deadline = time.monotonic() + timeout
    while True:
        n = len(ledger.acks_after(kind, ns, cursor))
        if n > 0 or abort() or time.monotonic() >= deadline:
            return n
        time.sleep(0.01)


def kill_load_summary(cycles: list[dict[str, Any]]) -> tuple[int, int]:
    """`(kills_under_write_load, idle_kills)` from the finalized per-cycle `inflight_at_kill` (R5 P1-6)."""
    under = sum(1 for c in cycles if int(c.get("inflight_at_kill", 0)) > 0)
    return under, len(cycles) - under


def check_kill_workload_coverage(
    cycles: list[dict[str, Any]], acks_by_kind: dict[str, int]
) -> list[str]:
    """Require acks across ALL 4 resource kinds AND concurrent in-flight writes during kills (P1-3)."""
    errs: list[str] = []
    missing_kinds = [k for k in KINDS if int(acks_by_kind.get(k, 0)) <= 0]
    if missing_kinds:
        errs.append(f"kill: zero acknowledged writes for resource kinds: {', '.join(missing_kinds)}")
    under_load = sum(1 for c in cycles if int(c.get("inflight_at_kill", 0)) > 0)
    if cycles and under_load == 0:
        errs.append(f"kill: 0/{len(cycles)} kill cycles had concurrent in-flight writes (all kills were idle)")
    return errs


# ---------------------------------------------------------------------------
# Filesystem / process safety (P1-12, P1-13)
# ---------------------------------------------------------------------------


def filesystem_type(path: pathlib.Path, mountinfo: bytes | str | None = None) -> str:
    """fstype of the mount containing `path` (longest mount-point prefix in raw-bytes mountinfo)."""
    if mountinfo is None:
        raw = pathlib.Path("/proc/self/mountinfo").read_bytes()
    elif isinstance(mountinfo, str):
        raw = mountinfo.encode("utf-8", errors="surrogateescape")
    else:
        raw = mountinfo
    target = os.fsencode(os.path.realpath(path))
    best = b""
    best_type = b"unknown"
    for _mnt_id, _parent_id, mnt, fstype in parse_mountinfo_bytes(raw):
        inside = target == mnt or target.startswith(mnt.rstrip(b"/") + b"/")
        if inside and len(mnt) >= len(best):
            best, best_type = mnt, fstype
    return best_type.decode("utf-8", errors="replace")


def refuse_volatile(path: pathlib.Path, fs_type_of: Callable[[pathlib.Path], str]) -> str:
    fstype = fs_type_of(path)
    if fstype in VOLATILE_FSTYPES:
        raise SafetyError(
            f"refusing --work-dir {path} on volatile filesystem {fstype!r}: power-loss qualification "
            "needs a durable WAL (and --allow-volatile-wal is never passed)"
        )
    return fstype


def wal_lock_free(wal_dir: pathlib.Path, pinned_root: PinnedDir | None = None) -> bool:
    """True iff nobody holds the rk-wal directory `flock` (probe-and-release)."""
    if pinned_root is not None:
        try:
            fd = _open_confined_dir(wal_dir, pinned_root)
        except FileNotFoundError:
            return True
    elif not wal_dir.is_dir():
        return True
    else:
        fd = os.open(wal_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    finally:
        os.close(fd)


class ProcStateUnknown(Exception):
    """`/proc/<pid>/stat` exists but could not be read/parsed (EACCES, EIO, ...): liveness UNKNOWN (R4 P1-4)."""


def _read_proc_stat(pid: int) -> str:
    return pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")


def proc_stat_lookup(pid: int) -> tuple[str, int, int, int, int] | None:
    """`(state, ppid, pgid, sid, starttime)` of `pid`; None ONLY when it is confirmed gone.

    R4 P1-4: `FileNotFoundError`/`ProcessLookupError` (ENOENT/ESRCH) mean the
    process is dead and reaped; any other `OSError` (EACCES, EIO, ...) or an
    unparsable stat line raises `ProcStateUnknown` and must never be read as "dead".
    """
    try:
        raw = _read_proc_stat(pid)
    except (FileNotFoundError, ProcessLookupError):
        return None
    except OSError as e:
        raise ProcStateUnknown(f"/proc/{pid}/stat unreadable: {type(e).__name__} (errno={e.errno})") from e
    parts = raw.rsplit(")", 1)
    fields = parts[1].split() if len(parts) == 2 else []
    if len(fields) <= 19:
        raise ProcStateUnknown(f"/proc/{pid}/stat unparsable")
    try:
        return fields[0], int(fields[1]), int(fields[2]), int(fields[3]), int(fields[19])
    except ValueError as e:
        raise ProcStateUnknown(f"/proc/{pid}/stat unparsable") from e


def proc_stat_info(pid: int) -> tuple[str, int, int, int, int] | None:
    """Diagnostic-only lenient `proc_stat_lookup`: None when gone OR unreadable (never used to retire ownership)."""
    try:
        return proc_stat_lookup(pid)
    except ProcStateUnknown:
        return None


def _proc_has_owner_token(pid: int, token_entry: bytes) -> bool:
    try:
        env_bytes = pathlib.Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return False
    return token_entry in env_bytes.split(b"\0")


def processes_holding(root: pathlib.Path) -> list[int]:
    """Diagnostic-only: PIDs (readable by us) with an open fd or cwd beneath `root`."""
    prefix = os.path.realpath(root).rstrip("/") + "/"
    me = os.getpid()
    out: list[int] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == me:
            continue
        base = f"/proc/{entry}"
        try:
            links = [os.readlink(f"{base}/cwd")]
            links += [os.readlink(f"{base}/fd/{fd}") for fd in os.listdir(f"{base}/fd")]
        except OSError:
            continue
        if any((ln + "/").startswith(prefix) for ln in links):
            out.append(int(entry))
    return sorted(out)


def session_members(sid: int) -> list[int]:
    out = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        info = proc_stat_info(int(entry))
        if info is not None and info[3] == sid and info[0] != "Z":
            out.append(int(entry))
    return sorted(out)


def _pid_gone(pid: int, expected_starttime: int | None = None) -> bool:
    try:
        info = proc_stat_lookup(pid)
    except ProcStateUnknown:
        # R4 P1-4: unreadable /proc state is UNKNOWN, never proof of death.
        return False
    if info is None or info[0] == "Z":
        return True
    if expected_starttime is not None and info[4] != expected_starttime:
        return True
    return False


def _pidfd_pid(pidfd: int) -> int | None:
    """Read kernel `Pid:` from `/proc/self/fdinfo/<pidfd>` if exposed."""
    try:
        info = pathlib.Path(f"/proc/self/fdinfo/{pidfd}").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in info.splitlines():
        if line.startswith("Pid:"):
            try:
                return int(line.split(":", 1)[1].strip())
            except ValueError:
                return None
    return None


def _pidfd_signal(pid: int, expected_start: int, sig: int) -> bool:
    """Send `sig` to `(pid, expected_start)` via Linux `pidfd_open` + `pidfd_send_signal`.

    Binds the pidfd BEFORE verifying `/proc/<pid>/stat` starttime so PID reuse
    cannot redirect the signal to an unrelated process.
    """
    try:
        pidfd = os.pidfd_open(pid, 0)
    except OSError:
        return False
    try:
        try:
            info = proc_stat_lookup(pid)
        except ProcStateUnknown:
            return False  # identity unverifiable: never signal, caller keeps it as a survivor
        if info is None or info[0] == "Z" or info[4] != expected_start:
            return False
        fd_pid = _pidfd_pid(pidfd)
        if fd_pid is not None and fd_pid != pid:
            return False
        try:
            signal.pidfd_send_signal(pidfd, sig)
        except OSError:
            pass
        return True
    finally:
        os.close(pidfd)


def kill_owned_pids(targets: list[tuple[int, int]], wait: float = 5.0) -> list[int]:
    """SIGKILL verified `(pid, starttime)` targets via `pidfd`; returns any PIDs still alive after `wait`.

    R3 P1-2: a target whose `pidfd_open`/signal failed is NEVER dropped from the
    survival accounting: every target is re-checked by `(pid, starttime)` identity.
    """
    me = os.getpid()
    accounted: list[tuple[int, int]] = []
    for pid, expected_start in targets:
        if pid <= 1 or pid == me:
            continue
        accounted.append((pid, expected_start))
        _pidfd_signal(pid, expected_start, signal.SIGKILL)
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline and not all(_pid_gone(p, st) for p, st in accounted):
        time.sleep(0.02)
    return sorted({p for p, st in accounted if not _pid_gone(p, st)})


def kill_pids(pids: list[int], wait: float = 5.0) -> None:
    """Helper for test cleanup: SIGKILL `pids` and wait (bounded) until gone or zombie."""
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline and not all(_pid_gone(p) for p in pids):
        time.sleep(0.02)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def build_server_argv(
    binary: pathlib.Path, data_dir: pathlib.Path, port: int, extra: list[str], runtime: str = RUNTIME_FAKE
) -> list[str]:
    if runtime not in RUNTIME_MODES:
        raise SafetyError(f"unknown --runtime {runtime!r}")
    for arg in extra:
        if arg.split("=", 1)[0] in FORBIDDEN_SERVER_FLAGS:
            raise SafetyError(f"refusing server flag {arg!r}: power-loss qualification requires a durable WAL")
        if arg.split("=", 1)[0] in ("--data-dir", "--bind-addr", "--kubeconfig", "--wal-fdatasync", "--fake-runtime"):
            raise SafetyError(f"server flag {arg!r} is owned by the harness (use --runtime)")
        if runtime == RUNTIME_REAL and arg.split("=", 1)[0] in REAL_RUNTIME_FORBIDDEN_FLAGS:
            raise SafetyError(
                f"refusing server flag {arg!r} with --runtime real: containers must outlive a server "
                "SIGKILL under an externally supervised runtime to prove re-adoption"
            )
    argv = [
        str(binary),
        "server",
        "--single-node",
        "--data-dir",
        str(data_dir),
        "--bind-addr",
        f"127.0.0.1:{port}",
        "--wal-fdatasync",
        *(["--fake-runtime"] if runtime == RUNTIME_FAKE else []),
        "--no-proxy",
        "--no-metrics",
        # No built-in CoreDNS add-on (UX part 1 S6, default on since 7951b684): its kube-system pod's mounts/netns
        # would appear mid-run and be misread as leaked resources of the sentinel (rc2 cpl-a1 cycle 737).
        "--no-coredns",
        *extra,
    ]
    if any(a.split("=", 1)[0] in FORBIDDEN_SERVER_FLAGS for a in argv) or "--wal-fdatasync" not in argv:
        raise SafetyError("internal: server argv lost its durable-WAL guarantee")
    if runtime == RUNTIME_REAL and any(a.split("=", 1)[0] in REAL_RUNTIME_FORBIDDEN_FLAGS for a in argv):
        raise SafetyError("internal: --runtime real argv carries a fake/owned runtime flag")
    return argv


# ---------------------------------------------------------------------------
# mTLS API client (stdlib only; credentials parsed from admin.kubeconfig)
# ---------------------------------------------------------------------------


TLS_FILES = (
    ("certificate-authority-data", "ca.crt"),
    ("client-certificate-data", "client.crt"),
    ("client-key-data", "client.key"),
)


def _write_fresh_secret_file(dir_fd: int, name: str, data: bytes, expect_dev: int, expect_mnt: int) -> tuple[int, int]:
    """Create `name` in `dir_fd` with `O_CREAT|O_EXCL|O_NOFOLLOW` (never `O_TRUNC`) and verify BEFORE writing.

    R4 P1-5: the opened FD's `(st_dev, mnt_id)`, type, link count and emptiness are
    checked before a single byte is written; returns the file's `(st_dev, st_ino)`.
    """
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    except FileExistsError as e:
        raise SafetyError(f"refusing pre-existing TLS file {name!r} in a fresh credential directory") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size != 0:
            raise SafetyError(f"refusing TLS file {name!r}: not a fresh, singly-linked, empty regular file")
        if st.st_dev != expect_dev or fd_mount_id(fd) != expect_mnt:
            raise SafetyError(f"refusing TLS file {name!r}: outside the pinned run-dir mount")
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError(errno.EIO, f"short write to {name}")
            view = view[n:]
        return st.st_dev, st.st_ino
    except BaseException:
        try:
            os.unlink(name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    finally:
        os.close(fd)


def _open_verified_secret_file(dir_fd: int, name: str, ident: tuple[int, int]) -> int:
    """Open `name` read-only (`O_NOFOLLOW`) and require the exact pinned `(st_dev, st_ino)` (R4 P1-5)."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != ident or not stat.S_ISREG(st.st_mode):
            raise SafetyError(f"TLS file {name!r} changed identity between write and load")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _fd_magic_path(fd: int, ident: tuple[int, int]) -> str:
    """`/proc/self/fd/<fd>` for OpenSSL, after verifying it still resolves to the pinned inode (R4 P1-5)."""
    path = f"/proc/self/fd/{fd}"
    st = os.stat(path)
    if (st.st_dev, st.st_ino) != ident:
        raise SafetyError(f"{path} does not resolve to the pinned TLS file")
    return path


class KubeClient:
    def __init__(
        self,
        kubeconfig: pathlib.Path,
        tls_dir: pathlib.Path,
        pinned_root: PinnedDir | None = None,
        kubeconfig_root: PinnedDir | None = None,
    ) -> None:
        # R3 P1-4: credentials are read and written relative to the pinned run-dir FD;
        # R4 P1-6: the kubeconfig is read relative to the server's pinned data-dir FD.
        text = read_confined_bytes(kubeconfig, kubeconfig_root or pinned_root).decode("utf-8")
        m = re.search(r'server:\s*["\']?(https://[^\s"\']+)["\']?', text)
        if m is None:
            raise VerificationError("no https server URL in kubeconfig")
        host_port = m.group(1).removeprefix("https://").rstrip("/")
        if host_port.startswith("["):
            host, port_s = host_port[1:].rsplit("]:", 1)
        else:
            host, port_s = host_port.rsplit(":", 1)
        self.host, self.port = host, int(port_s)
        creds: dict[str, bytes] = {}
        for key, _fname in TLS_FILES:
            mm = re.search(rf'{key}:\s*["\']?([A-Za-z0-9+/=]+)["\']?', text)
            if mm is None:
                raise VerificationError(f"missing {key} in kubeconfig")
            creds[key] = base64.b64decode(mm.group(1))
        if pinned_root is not None:
            mkdir_confined(tls_dir, pinned_root)
        else:
            tls_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        tls_fd = _open_confined_dir(tls_dir, pinned_root)
        fresh_fd: int | None = None
        fresh_name: str | None = None
        written: list[str] = []
        read_fds: dict[str, tuple[int, tuple[int, int]]] = {}
        try:
            tls_st = os.fstat(tls_fd)
            expect_dev = pinned_root.st_dev if pinned_root is not None else tls_st.st_dev
            expect_mnt = pinned_root.mnt_id if pinned_root is not None else fd_mount_id(tls_fd)
            # R4 P1-5: a freshly created, uniquely named 0700 directory per client: no
            # credential is ever written through O_TRUNC onto a pre-existing entry.
            for _ in range(16):
                cand = f"c-{secrets.token_hex(8)}"
                try:
                    os.mkdir(cand, 0o700, dir_fd=tls_fd)
                except FileExistsError:
                    continue
                fresh_name = cand
                break
            if fresh_name is None:
                raise SafetyError("failed to allocate a fresh TLS credential directory")
            try:
                fresh_fd = os.open(fresh_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=tls_fd)
            except OSError as e:
                raise SafetyError(f"refusing swapped TLS credential directory {fresh_name!r}: {e}") from e
            fst = os.fstat(fresh_fd)
            if (
                fst.st_uid != os.geteuid()
                or (fst.st_mode & 0o077) != 0
                or fst.st_dev != expect_dev
                or fd_mount_id(fresh_fd) != expect_mnt
            ):
                raise SafetyError(f"refusing TLS credential directory {fresh_name!r}: owner/mode/mount mismatch")
            for key, fname in TLS_FILES:
                ident = _write_fresh_secret_file(fresh_fd, fname, creds[key], expect_dev, expect_mnt)
                written.append(fname)
                read_fds[key] = (_open_verified_secret_file(fresh_fd, fname, ident), ident)
            # Trust anchor loaded from memory (never re-read by pathname).
            ca_pem = creds["certificate-authority-data"].decode("ascii", errors="replace")
            self.ctx = ssl.create_default_context(cadata=ca_pem)
            # OpenSSL reads the client cert/key through the verified FDs, never by pathname.
            cert_fd, cert_ident = read_fds["client-certificate-data"]
            key_fd, key_ident = read_fds["client-key-data"]
            self.ctx.load_cert_chain(_fd_magic_path(cert_fd, cert_ident), _fd_magic_path(key_fd, key_ident))
        finally:
            for fd, _ident in read_fds.values():
                os.close(fd)
            if fresh_fd is not None:
                # Key material is in the SSLContext now; remove it from disk via the pinned FDs.
                for fname in written:
                    try:
                        os.unlink(fname, dir_fd=fresh_fd)
                    except OSError:
                        pass
                os.close(fresh_fd)
                try:
                    os.rmdir(fresh_name, dir_fd=tls_fd)
                except OSError:
                    pass
            os.close(tls_fd)

    def connect(self, timeout: float) -> http.client.HTTPSConnection:
        return http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)

    def request(
        self,
        method: str,
        path: str,
        body: Any = None,
        timeout: float = 15.0,
        on_sent: Callable[[], Any] | None = None,
    ) -> tuple[int, Any]:
        """One HTTPS exchange. `on_sent` fires once the FULL request (headers + body) was
        handed to the connected TLS socket, i.e. the write provably entered transport
        (R5 P1-5); a request that failed to connect or send never calls it."""
        conn = self.connect(timeout)
        try:
            headers = {"Accept": "application/json"}
            payload = None
            if body is not None:
                payload = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
            conn.request(method, path, body=payload, headers=headers)
            if on_sent is not None:
                on_sent()
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        if not raw:
            return status, None
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, raw.decode(errors="replace")

    def get(self, path: str, timeout: float = 15.0) -> tuple[int, Any]:
        return self.request("GET", path, timeout=timeout)


class WatchStream:
    """Background reader of one `?watch=1` stream into a queue of decoded events."""

    def __init__(self, kube: KubeClient, path: str, timeout: float) -> None:
        self.events: "queue.Queue[dict[str, Any] | None]" = queue.Queue()
        self.conn = kube.connect(timeout)
        self.conn.request("GET", path, headers={"Accept": "application/json"})
        self.resp = self.conn.getresponse()
        self.status = self.resp.status
        self.thread: threading.Thread | None = None
        if self.status == 200:
            self.thread = threading.Thread(target=self._pump, daemon=True)
            self.thread.start()
        else:
            self.body = self.resp.read()[:500]

    def _pump(self) -> None:
        try:
            while True:
                line = self.resp.readline()
                if not line:
                    break
                if line.strip():
                    self.events.put(json.loads(line))
        except Exception:  # noqa: BLE001 - stream torn down by close() or timeout
            pass
        finally:
            self.events.put(None)

    def next_event(self, timeout: float) -> dict[str, Any] | None:
        try:
            return self.events.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self) -> None:
        sock = self.conn.sock
        try:
            if sock is not None:
                sock.shutdown(socket.SHUT_RDWR)  # unblocks the reader without an SSL close race
        except OSError:
            pass
        if self.thread is not None:
            self.thread.join(timeout=5)
        try:
            self.conn.close()
        except Exception:  # noqa: BLE001
            pass


# ---------------------------------------------------------------------------
# Server process lifecycle with strict owned-process tracking (P1-13)
# ---------------------------------------------------------------------------


class ServerProcess:
    """One `rustkube-server-single` incarnation-series on a fixed data dir and port."""

    def __init__(
        self,
        binary: pathlib.Path,
        data_dir: pathlib.Path,
        run_dir: pathlib.Path,
        label: str,
        extra: list[str],
        secret_values: list[str] | None = None,
        pinned_root: PinnedDir | None = None,
        data_pin: PinnedDir | None = None,
        runtime: str = RUNTIME_FAKE,
    ) -> None:
        self.binary = binary
        self.runtime = runtime
        self.data_dir = data_dir
        self.run_dir = run_dir
        self.pinned_root = pinned_root
        # R4 P1-6: the creation-time pin (open FD + (st_dev, st_ino, mnt_id)) of `data_dir`.
        self.data_pin = data_pin
        self.label = label
        self.port = pick_free_port()
        self.argv = build_server_argv(binary, data_dir, self.port, extra, runtime)
        self.secret_values = list(secret_values or ())
        self.proc: subprocess.Popen[bytes] | None = None
        self.starts = 0
        self.log_path = run_dir / f"{label}-server.log"
        self._log_fh: Any = None
        self.identity: dict[str, Any] | None = None
        self.last_ready_error = ""
        # Active owned-process tracking: (pid -> starttime), (pgid -> leader_starttime),
        # (sid -> leader_starttime), pidfd of current child, and active owner tokens.
        self._proc_pidfd: int | None = None
        self._proc_starttime: int | None = None
        self._current_owner_token: bytes | None = None
        self.owned_procs: dict[int, int] = {}
        self.owned_pgids: dict[int, int] = {}
        self.owned_sids: dict[int, int] = {}
        self.owner_tokens: set[bytes] = set()

    @property
    def wal_dir(self) -> pathlib.Path:
        return self.data_dir / "store" / "wal"

    @property
    def data_root(self) -> PinnedDir | None:
        """Pin that every data-dir path (WAL, store, kubeconfig) is resolved relative to (R4 P1-6)."""
        return self.data_pin if self.data_pin is not None else self.pinned_root

    def release_data_pin(self) -> None:
        if self.data_pin is not None:
            self.data_pin.close()

    def _server_opened_pinned_data_dir(self) -> bool:
        """True once the live server holds an FD on the PINNED data dir / store / WAL inodes (R4 P1-6).

        Post-launch proof that the server opened the exact creation-time directory,
        not a replacement swapped in at the `--data-dir` pathname.
        """
        if self.data_pin is None or self.proc is None:
            return True
        idents = {(self.data_pin.st_dev, self.data_pin.st_ino)}
        for sub in ("store", "store/wal"):
            try:
                fd = _open_confined_dir(self.data_dir / sub, self.data_pin)
            except (OSError, SafetyError):
                continue
            try:
                st = os.fstat(fd)
                idents.add((st.st_dev, st.st_ino))
                if sub == "store/wal":
                    for name in os.listdir(fd):
                        lst = os.lstat(name, dir_fd=fd)
                        if stat.S_ISREG(lst.st_mode):
                            idents.add((lst.st_dev, lst.st_ino))
            finally:
                os.close(fd)
        base = f"/proc/{self.proc.pid}/fd"
        try:
            names = os.listdir(base)
        except OSError:
            return False
        for n in names:
            try:
                st = os.stat(f"{base}/{n}")
            except OSError:
                continue
            if (st.st_dev, st.st_ino) in idents:
                return True
        return False

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def _close_proc_pidfd(self) -> None:
        if self._proc_pidfd is not None:
            try:
                os.close(self._proc_pidfd)
            except OSError:
                pass
            self._proc_pidfd = None

    def _retire_reaped_proc(self, reaped_pid: int | None) -> None:
        """Retire expired ownership records as soon as an owned process exits/is reaped."""
        self._close_proc_pidfd()
        self._proc_starttime = None
        self._current_owner_token = None
        if reaped_pid is not None:
            self.owned_procs.pop(reaped_pid, None)
        self.snapshot_owned_descendants()

    def _open_log(self) -> None:
        """(Re)create this incarnation's server log via the pinned run-dir FD (R3 P1-4).

        `unlinkat` + `openat(O_CREAT|O_EXCL|O_NOFOLLOW)` relative to the pinned FD:
        a run dir renamed away and replaced by a decoy can never receive the log.
        """
        self._close_log()
        name = self.log_path.name
        if self.pinned_root is not None:
            if self.log_path.parent != self.pinned_root.path:
                raise SafetyError(f"{self.label}: server log {name} must live directly in the pinned run dir")
            dir_fd, own_fd = self.pinned_root.fd, False
        else:
            dir_fd, own_fd = os.open(self.run_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW), True
        try:
            try:
                os.unlink(name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
        finally:
            if own_fd:
                os.close(dir_fd)
        self._log_fh = os.fdopen(fd, "wb")

    def _verify_launch_paths(self) -> None:
        """Right before handing `--data-dir` to the server, prove the pathname still names the pinned inodes.

        R4 P1-6: compared against the data dir's CREATION-TIME identity (retained pin),
        never against whatever currently occupies the name.
        """
        if self.pinned_root is not None:
            verify_pinned_path(self.pinned_root, self.data_dir, expect_sub=self.data_pin)

    def start(self) -> None:
        if self.alive():
            raise VerificationError(f"{self.label}: server already running")
        if not wal_lock_free(self.wal_dir, self.data_root):
            raise VerificationError(f"{self.label}: WAL lock held before start (orphaned lock)")
        self._close_proc_pidfd()
        self._verify_launch_paths()
        self._open_log()
        self.starts += 1
        token = f"rk-cpl-{os.getpid()}-{self.label}-{self.starts}-{secrets.token_hex(8)}"
        tok_bytes = f"{OWNER_ENV_VAR}={token}".encode()
        self._current_owner_token = tok_bytes
        self.owner_tokens.add(tok_bytes)
        env = {**os.environ, OWNER_ENV_VAR: token}
        self.proc = subprocess.Popen(
            self.argv,
            stdin=subprocess.DEVNULL,
            stdout=self._log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env=env,
        )
        try:
            self._proc_pidfd = os.pidfd_open(self.proc.pid, 0)
        except OSError:
            self._proc_pidfd = None
        info = proc_stat_info(self.proc.pid)
        if info is not None:
            self._proc_starttime = info[4]
            self.owned_procs[self.proc.pid] = info[4]
            self.owned_pgids[self.proc.pid] = info[4]
            self.owned_sids[self.proc.pid] = info[4]

    def snapshot_owned_descendants(self) -> list[tuple[int, int]]:
        """Discover live verified processes owned by this ServerProcess and retire expired records."""
        me = os.getpid()
        all_stats: dict[int, tuple[str, int, int, int, int]] = {}
        # R4 P1-4: PIDs whose /proc state is unreadable (EACCES/EIO): alive-or-dead UNKNOWN.
        unknown: set[int] = set()
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid == me:
                continue
            try:
                info = proc_stat_lookup(pid)
            except ProcStateUnknown:
                unknown.add(pid)
                continue
            if info is not None and info[0] != "Z":
                all_stats[pid] = info
        for pid in set(self.owned_procs) | set(self.owned_pgids) | set(self.owned_sids):
            if pid not in all_stats and pid not in unknown and pid != me:
                # Not listed (or listed before it appeared): probe it directly.
                try:
                    info = proc_stat_lookup(pid)
                except ProcStateUnknown:
                    unknown.add(pid)
                    continue
                if info is not None and info[0] != "Z":
                    all_stats[pid] = info

        unreaped_pid = self.proc.pid if (self.proc is not None and self.proc.returncode is None) else None
        found: dict[int, int] = {}
        # R5 P1-1: recorded PIDs whose /proc state is unreadable. They stay reported as
        # unresolved owned survivors but are NEVER verified ancestors: a reused PID's
        # current children must not inherit ownership through PPID descent (step 5).
        unknown_survivors: dict[int, int] = {}

        # 1. Previously recorded (pid, starttime) still alive with identical starttime; retire dead/reused PIDs.
        for pid, st_time in list(self.owned_procs.items()):
            info = all_stats.get(pid)
            if info is not None and info[4] == st_time:
                found[pid] = st_time
            elif pid in unknown:
                # R4 P1-4: NEVER forget a recorded identity on EACCES/EIO: it stays an
                # unresolved owned survivor so cleanup fails explicitly instead of returning [].
                unknown_survivors[pid] = st_time
            else:
                self.owned_procs.pop(pid, None)

        # 2. Active owned process groups: numeric pgid matches only while leader continuity holds
        #    (leader alive with its recorded starttime, or our still-unreaped child).
        for pgid, leader_st in list(self.owned_pgids.items()):
            if pgid in unknown:
                continue  # R4 P1-4: leader state unknown: keep the record, select nothing by number
            leader_info = all_stats.get(pgid)
            if leader_info is not None and leader_info[4] != leader_st:
                self.owned_pgids.pop(pgid, None)
                continue
            if leader_info is None and pgid != unreaped_pid:
                # R3 P1-1: leader gone (reaped) -> the numeric pgid may now name an unrelated
                # group; members are owned only via token (4) or verified-ancestor (5) evidence.
                self.owned_pgids.pop(pgid, None)
                continue
            members = [
                (pid, info[4])
                for pid, info in all_stats.items()
                if info[2] == pgid and info[4] >= leader_st
            ]
            if not members:
                if pgid != unreaped_pid:
                    self.owned_pgids.pop(pgid, None)
                continue
            for pid, st_time in members:
                found[pid] = st_time

        # 3. Active owned sessions: same leader-continuity requirement as process groups.
        for sid, leader_st in list(self.owned_sids.items()):
            if sid in unknown:
                continue  # R4 P1-4: leader state unknown: keep the record, select nothing by number
            leader_info = all_stats.get(sid)
            if leader_info is not None and leader_info[4] != leader_st:
                self.owned_sids.pop(sid, None)
                continue
            if leader_info is None and sid != unreaped_pid:
                # R3 P1-1: leader gone (reaped) -> the numeric sid may now name an unrelated
                # group; members are owned only via token (4) or verified-ancestor (5) evidence.
                self.owned_sids.pop(sid, None)
                continue
            members = [
                (pid, info[4])
                for pid, info in all_stats.items()
                if info[3] == sid and info[4] >= leader_st
            ]
            if not members:
                if sid != unreaped_pid:
                    self.owned_sids.pop(sid, None)
                continue
            for pid, st_time in members:
                found[pid] = st_time

        # 4. Owner env token match (catches setsid orphans); retire tokens with zero live holders.
        if self.owner_tokens:
            active_tokens: set[bytes] = set()
            for pid, info in all_stats.items():
                matched = [tok for tok in self.owner_tokens if _proc_has_owner_token(pid, tok)]
                if matched:
                    found[pid] = info[4]
                    active_tokens.update(matched)
            current_tok = self._current_owner_token if unreaped_pid is not None else None
            for tok in list(self.owner_tokens):
                if tok not in active_tokens and tok != current_tok:
                    self.owner_tokens.discard(tok)

        # 5. Transitive descendants of any VERIFIED owned process (child starttime >= parent starttime).
        #    R5 P1-1: `unknown_survivors` are deliberately absent from `found` here.
        changed = True
        while changed:
            changed = False
            for pid, info in all_stats.items():
                parent_st = found.get(info[1])
                if pid not in found and parent_st is not None and info[4] >= parent_st:
                    found[pid] = info[4]
                    changed = True

        self.owned_procs.update(found)
        survivors = dict(unknown_survivors)
        survivors.update(found)
        return sorted(survivors.items())

    def live_owned_targets(self) -> list[tuple[int, int]]:
        return self.snapshot_owned_descendants()

    def _read_log(self) -> bytes:
        try:
            return read_confined_bytes(self.log_path, self.pinned_root)
        except (OSError, SafetyError):
            return b""

    def raw_log(self) -> str:
        return self._read_log().decode(errors="replace")

    def log_tail(self) -> str:
        data = self._read_log()
        return redact_text(data[-LOG_TAIL_BYTES:].decode(errors="replace"), self.secret_values)

    def wait_ready(self, timeout: float) -> tuple[str, KubeClient | None]:
        """Returns ("ready", client), ("refused", None) on exit, or ("timeout", None)."""
        kc = self.data_dir / "admin.kubeconfig"
        deadline = time.monotonic() + timeout
        kubeconfig_seen = False
        pinned_dir_open = False
        while time.monotonic() < deadline:
            if self.proc is None or self.proc.poll() is not None:
                if self.proc is not None:
                    self._retire_reaped_proc(self.proc.pid)
                return "refused", None
            if self._kubeconfig_ready(kc):
                kubeconfig_seen = True
                if not pinned_dir_open:
                    # R4 P1-6: post-launch, the server must hold the pinned data-dir inodes.
                    pinned_dir_open = self._server_opened_pinned_data_dir()
                    if not pinned_dir_open:
                        self.last_ready_error = "server has not opened the pinned --data-dir inodes"
                        time.sleep(0.1)
                        continue
                try:
                    kube = KubeClient(kc, self.run_dir / f"{self.label}-tls", self.pinned_root, self.data_pin)
                    if kube.get("/readyz", timeout=3.0)[0] == 200:
                        st, version = kube.get("/version", timeout=5.0)
                        if st != 200:
                            raise SafetyError(f"/version returned HTTP {st}")
                        self.identity = verify_server_identity(version)
                        return "ready", kube
                except (OSError, http.client.HTTPException, ssl.SSLError, ValueError, VerificationError) as e:
                    self.last_ready_error = redact_text(f"{type(e).__name__}: {e}", self.secret_values)
            time.sleep(0.1)
        if kubeconfig_seen and not pinned_dir_open:
            raise SafetyError(
                f"{self.label}: server never opened the pinned --data-dir inode (data directory swapped after launch?)"
            )
        return "timeout", None

    def _kubeconfig_ready(self, kc: pathlib.Path) -> bool:
        try:
            fd = _open_confined_regular(kc, os.O_RDONLY, self.data_root)
        except (OSError, SafetyError):
            return False
        try:
            return os.fstat(fd).st_size > 0
        finally:
            os.close(fd)

    def require_ready(self, timeout: float) -> KubeClient:
        outcome, kube = self.wait_ready(timeout)
        if kube is None:
            rc = self.proc.returncode if self.proc else None
            raise VerificationError(
                f"{self.label}: server not ready ({outcome}, rc={rc}, last error: {self.last_ready_error}):\n{self.log_tail()}"
            )
        return kube

    def _signal_current_proc(self, sig: int) -> None:
        if self.proc is None:
            return
        if self._proc_pidfd is not None:
            try:
                signal.pidfd_send_signal(self._proc_pidfd, sig)
                return
            except OSError:
                return
        if self._proc_starttime is not None:
            _pidfd_signal(self.proc.pid, self._proc_starttime, sig)

    def send_sigkill(self) -> None:
        """Immediately send SIGKILL to the pinned server pidfd (no pre-kill /proc scan)."""
        if self.proc is None:
            raise VerificationError(f"{self.label}: no server to kill")
        self._signal_current_proc(signal.SIGKILL)

    def wait_exit(self, timeout: float = 60.0) -> int:
        if self.proc is None:
            raise VerificationError(f"{self.label}: no server to wait on")
        pid = self.proc.pid
        rc = self.proc.wait(timeout=timeout)
        self._close_log()
        self._retire_reaped_proc(pid)
        return rc

    def sigkill(self) -> int:
        self.send_sigkill()
        return self.wait_exit()

    def sigterm(self, timeout: float) -> int | None:
        if self.proc is None:
            return None
        pid = self.proc.pid
        self.snapshot_owned_descendants()
        self._signal_current_proc(signal.SIGTERM)
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.cleanup()
            return None
        self._close_log()
        self._retire_reaped_proc(pid)
        return rc

    def post_exit_checks(self) -> dict[str, Any]:
        owned_targets = self.live_owned_targets()
        owned_pids = [pid for pid, _ in owned_targets]
        holders = processes_holding(self.data_dir)
        observers = sorted(set(holders) - set(owned_pids))
        return {
            "wal_lock_free": wal_lock_free(self.wal_dir, self.data_root),
            "orphan_pids": owned_pids,
            "observer_pids": observers,
            "_owned_targets": owned_targets,
        }

    def _close_log(self) -> None:
        if self._log_fh is not None:
            self._log_fh.close()
            self._log_fh = None

    def cleanup(self) -> list[int]:
        """Terminate all verified owned server processes via pidfd; returns any surviving owned PIDs."""
        targets = self.snapshot_owned_descendants()
        reaped_pid: int | None = None
        if self.proc is not None and self.proc.poll() is None:
            self._signal_current_proc(signal.SIGKILL)
            if self._proc_pidfd is None and self._proc_starttime is None:
                # R5 P1-2: no recorded identity (pidfd_open + /proc stat both failed). Our
                # direct child cannot be PID-recycled while unreaped, so Popen.kill is safe.
                try:
                    self.proc.kill()
                except OSError:
                    pass
            try:
                self.proc.wait(timeout=30)
                reaped_pid = self.proc.pid
            except subprocess.TimeoutExpired:
                pass
        elif self.proc is not None:
            reaped_pid = self.proc.pid
        self._close_proc_pidfd()
        if reaped_pid is not None:
            self.owned_procs.pop(reaped_pid, None)
            self._proc_starttime = None
            self._current_owner_token = None
        surviving: set[int] = set()
        pending = list(targets)
        for _ in range(3):
            live = sorted(set(pending) | set(self.live_owned_targets()))
            pending = []
            if not live:
                break
            surviving = set(kill_owned_pids(live))
            if surviving:
                break
        # R3 P1-2: the final ownership scan is authoritative; anything still owned survived.
        final = self.snapshot_owned_descendants()
        surviving |= {pid for pid, _ in final}
        if self.proc is not None and self.proc.poll() is None:
            # R5 P1-2: an unreaped direct child is ALWAYS a survivor, recorded identity or not.
            surviving.add(self.proc.pid)
        self._close_log()
        return sorted(surviving)


# ---------------------------------------------------------------------------
# Concurrent write load (P1-3, P1-4, P1-6)
# ---------------------------------------------------------------------------

TRANSPORT_ERRORS = (OSError, http.client.HTTPException, ssl.SSLError, ValueError)
WRITER_THREAD_PREFIX = "rk-cpl-writer-"


class WriteLoad:
    """Writers, one per (kind, index), each owning disjoint keys; every write goes through the ledger."""

    def __init__(
        self,
        kube: KubeClient,
        ledger: OracleLedger,
        ns: str,
        kinds: tuple[str, ...],
        writers_per_kind: int,
        keys_per_writer: int,
        seed: int,
        cycle: int,
        live: dict[str, tuple[str, int]],
        secret_values: list[str] | None = None,
    ) -> None:
        self.kube, self.ledger, self.ns, self.cycle = kube, ledger, ns, cycle
        self.secret_values = list(secret_values or ())
        self.live = dict(live)
        self._live_lock = threading.Lock()
        self._stop = threading.Event()
        # Re-entrant: `dispatch_kill` holds it across `send_sigkill` (R3 P1-5).
        self._count_lock = threading.RLock()
        self._inflight_cond = threading.Condition(self._count_lock)
        self.acks = 0
        self.acks_by_kind: dict[str, int] = {k: 0 for k in kinds}
        self.inflight = 0
        self._next_req_id = 0
        self._active_reqs: set[int] = set()
        # R4 P1-3: `time.monotonic_ns()` taken the instant each HTTP exchange returned or
        # failed (BEFORE any lock), vs. the SIGKILL syscall window [started, done].
        self._end_ns: dict[int, int] = {}
        # R5 P1-5: `time.monotonic_ns()` taken the instant each request was fully handed to
        # the transport (KubeClient `on_sent`); only these can be "in flight" at SIGKILL.
        self._sent_ns: dict[int, int] = {}
        self.sent_inflight = 0
        self._aborted_reqs: set[int] = set()
        self._kill_pre_reqs: frozenset[int] = frozenset()
        self._kill_started_ns: int | None = None
        self._kill_done_ns: int | None = None
        self.errors = 0
        self.conflicts = 0
        self.violations: list[dict[str, Any]] = []
        self.fatal_error: BaseException | None = None
        self.threads: list[threading.Thread] = []
        # R6 P1-12: every thread whose `start()` was ATTEMPTED, recorded before the attempt so
        # `stop()` also joins writers launched by a `start()` interrupted mid-loop.
        self._launched: list[threading.Thread] = []
        for kind in kinds:
            for w in range(writers_per_kind):
                names = [f"{kind.lower()}-w{w}-k{k}" for k in range(keys_per_writer)]
                rng = random.Random(f"{seed}:{cycle}:{kind}:{w}")
                self.threads.append(threading.Thread(
                    target=self._run, args=(kind, names, rng), daemon=True, name=f"{WRITER_THREAD_PREFIX}{cycle}-{kind}-{w}"
                ))

    def start(self) -> None:
        for t in self.threads:
            if self._stop.is_set():
                return
            self._launched.append(t)
            t.start()

    def stop(self) -> None:
        """Stop and JOIN every writer; raise if any is still alive (R5 P1-12: none may outlive `run()`).

        R6 P1-12: safe after a `start()` interrupted at ANY point (e.g. SIGINT between two
        thread starts, or inside `Thread.start()` after the OS thread was spawned but before
        it reported started): every launched writer is joined, and the stop event is set
        first so a writer that only begins running now exits immediately.
        """
        self._stop.set()
        with self._inflight_cond:
            self._inflight_cond.notify_all()
        deadline = time.monotonic() + 60
        start_grace = time.monotonic() + 2.0
        for t in list(self._launched):
            while True:
                try:
                    t.join(timeout=max(0.0, deadline - time.monotonic()))
                    break
                except RuntimeError:
                    # Not started (yet): `start()` was interrupted before/inside `Thread.start()`.
                    if time.monotonic() >= start_grace:
                        break
                    time.sleep(0.005)
        alive = [t.name for t in self.threads if t.is_alive()]
        if alive:
            raise VerificationError(f"writer threads still alive after stop+join: {alive}")

    def writers_joined(self) -> bool:
        return all(not t.is_alive() for t in self.threads)

    def _bump(self, attr: str, delta: int = 1) -> None:
        with self._inflight_cond:
            setattr(self, attr, getattr(self, attr) + delta)
            if attr == "inflight":
                self._inflight_cond.notify_all()

    def _enter_inflight(self) -> int:
        with self._inflight_cond:
            self._next_req_id += 1
            req_id = self._next_req_id
            self._active_reqs.add(req_id)
            self._update_inflight_counts()
            self._inflight_cond.notify_all()
            return req_id

    def _stamp_done(self, req_id: int) -> int:
        """Record WHEN a request's HTTP exchange returned or failed; returns its end timestamp (ns).

        R4 P1-3: the monotonic timestamp is taken BEFORE acquiring the dispatch lock
        (so blocking behind an in-progress `dispatch_kill` can never make an exchange
        that already ended look like it ended after the SIGKILL syscall), and is
        recorded under that same lock.
        """
        now_ns = time.monotonic_ns()
        with self._inflight_cond:
            return self._end_ns.setdefault(req_id, now_ns)

    def _mark_sent(self, req_id: int) -> int:
        """Record WHEN request `req_id` was fully handed to the transport (R5 P1-5).

        Like `_stamp_done`, the timestamp is taken BEFORE acquiring the dispatch lock.
        """
        now_ns = time.monotonic_ns()
        with self._inflight_cond:
            ts = self._sent_ns.setdefault(req_id, now_ns)
            self._update_inflight_counts()
            self._inflight_cond.notify_all()
            return ts

    def _update_inflight_counts(self) -> None:
        self.inflight = len(self._active_reqs)
        self.sent_inflight = sum(1 for rid in self._active_reqs if rid in self._sent_ns and rid not in self._end_ns)

    def _exit_inflight(self, req_id: int, *, aborted: bool = False, done_ns: int | None = None) -> None:
        now_ns = time.monotonic_ns()
        with self._inflight_cond:
            self._end_ns.setdefault(req_id, done_ns if done_ns is not None else now_ns)
            self._active_reqs.discard(req_id)
            if aborted:
                self._aborted_reqs.add(req_id)
            self._update_inflight_counts()
            self._inflight_cond.notify_all()

    def _interrupted_by_kill(self, pre_ids: frozenset[int], kill_started_ns: int, kill_done_ns: int) -> frozenset[int]:
        """Requests in flight when the SIGKILL syscall STARTED whose exchange is still open or ended AFTER it completed.

        R4 P1-3: an exchange that ended before `kill_fn()` started, or inside the
        ambiguous `[kill_started_ns, kill_done_ns]` syscall window, is never counted;
        requests that later completed successfully are conservatively not counted.
        R5 P1-5: a request is only a candidate once it provably entered transport
        (`_sent_ns`) no later than `kill_started_ns`.
        """
        out: set[int] = set()
        for rid in pre_ids:
            sent_ns = self._sent_ns.get(rid)
            if sent_ns is None or sent_ns > kill_started_ns:
                continue
            end_ns = self._end_ns.get(rid)
            if end_ns is None:
                if rid in self._active_reqs:
                    out.add(rid)
            elif end_ns > kill_done_ns and end_ns > kill_started_ns:
                if rid in self._aborted_reqs or rid in self._active_reqs:
                    out.add(rid)
        return frozenset(out)

    def dispatch_kill(self, send_sigkill: Callable[[], Any]) -> int:
        """Fire `send_sigkill`; return how many writes were genuinely in flight across the SIGKILL syscall.

        R3 P1-5 / R4 P1-3: the active set is sampled and the syscall window stamped
        (`kill_started_ns` right before `send_sigkill()`, `kill_done_ns` right after)
        under the same lock that `_stamp_done`/`_exit_inflight` record under; only an
        exchange still open after the syscall returned can count as interrupted.
        """
        with self._inflight_cond:
            # R5 P1-5: only requests already handed to the transport can be in flight at SIGKILL.
            pre_ids = frozenset(rid for rid in self._active_reqs if rid not in self._end_ns and rid in self._sent_ns)
            self._kill_pre_reqs = pre_ids
            kill_started_ns = time.monotonic_ns()
            self._kill_started_ns = kill_started_ns
            send_sigkill()
            kill_done_ns = time.monotonic_ns()
            self._kill_done_ns = kill_done_ns
        with self._inflight_cond:
            return len(self._interrupted_by_kill(pre_ids, kill_started_ns, kill_done_ns))

    def _final_interrupted(self) -> frozenset[int]:
        """Every recorded write attempt interrupted by the SIGKILL, judged from ALL send/end/abort records (R6 P1-5/P1-6).

        Candidates are ALL requests with a recorded send stamp, NOT just the pre-lock
        `dispatch_kill` candidate set: `_mark_sent()` takes its timestamp before the
        dispatch lock, so a writer paused between the two is omitted from the dispatch
        snapshot even though it was handed to the transport before the SIGKILL syscall.
        `_interrupted_by_kill` still requires `sent_ns <= kill_started_ns`.
        """
        if self._kill_started_ns is None or self._kill_done_ns is None:
            return frozenset()
        candidates = frozenset(self._sent_ns)
        return self._interrupted_by_kill(candidates, self._kill_started_ns, self._kill_done_ns)

    def finalize_kill(self, dispatch_snapshot: int) -> dict[str, Any]:
        """Authoritative kill-cycle gate fields, computed ONLY after every writer has joined (R5 P1-6).

        `dispatch_kill()`'s return value is a pre-join snapshot: a request that already
        completed may still be waiting on the dispatch lock to record its end stamp, and
        (R6 P1-5/P1-6) a request already sent may still be waiting to record its send
        stamp. Once all writers joined, every send/end/abort record is final, and ALL of
        them are re-evaluated. `dispatch_snapshot` is kept as a diagnostic only.
        """
        if not self.writers_joined():
            raise VerificationError("kill accounting finalized while writer threads are still running")
        with self._inflight_cond:
            inflight = len(self._final_interrupted())
        aborted = self.aborted_at_kill_count()
        return {
            "inflight_at_kill": inflight,
            "inflight_at_dispatch_snapshot": int(dispatch_snapshot),
            "writes_aborted_at_kill": aborted,
            "kill_mode": "under-write-load" if inflight > 0 else "idle",
        }

    def aborted_at_kill_count(self) -> int:
        """Writes in flight at the SIGKILL syscall that terminated with a transport error AFTER it completed."""
        with self._inflight_cond:
            return len(self._final_interrupted() & frozenset(self._aborted_reqs))

    def _record_ack_count(self, kind: str) -> None:
        with self._count_lock:
            self.acks += 1
            self.acks_by_kind[kind] = self.acks_by_kind.get(kind, 0) + 1

    def snapshot_acks_by_kind(self) -> dict[str, int]:
        with self._count_lock:
            return dict(self.acks_by_kind)

    def wait_for_inflight(self, timeout: float) -> int:
        """Wait until at least one HTTP write request is in flight IN TRANSPORT (or timeout/stop) (R5 P1-5)."""
        deadline = time.monotonic() + timeout
        with self._inflight_cond:
            while self.sent_inflight <= 0 and not self._stop.is_set() and self.fatal_error is None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._inflight_cond.wait(timeout=min(0.05, rem))
            return self.sent_inflight

    def _record_fatal(self, exc: BaseException) -> None:
        with self._inflight_cond:
            if self.fatal_error is None:
                self.fatal_error = exc
            self._stop.set()
            self._inflight_cond.notify_all()

    def _run(self, kind: str, names: list[str], rng: random.Random) -> None:
        i = 0
        while not self._stop.is_set():
            name = names[i % len(names)]
            i += 1
            try:
                self.write_once(kind, name, rng)
            except LedgerIOError as e:
                self._record_fatal(e)
                return
            except TRANSPORT_ERRORS:
                self._bump("errors")
                self._stop.wait(0.02)
            except Exception as e:  # noqa: BLE001 - surfaced as a violation, never swallowed
                key = object_key(kind, self.ns, name)
                self.violations.append({
                    "key": key,
                    "verdict": "writer-exception",
                    "cycle": self.cycle,
                    "error": redact_text(f"{type(e).__name__}: {e}", self.secret_values)[:300],
                })
                return

    def _resync(self, kind: str, name: str) -> bool:
        """Resolve an uncertain write by reading back; returns True when the key is writable."""
        key = object_key(kind, self.ns, name)
        acked, pending = self.ledger.snapshot()
        status, obj = self.kube.get(object_path(kind, self.ns, name), timeout=10.0)
        verdict, detail = classify_key(kind, acked.get(key), pending.get(key), status, obj)
        if verdict in VIOLATIONS:
            self.violations.append({"key": key, "verdict": verdict, "cycle": self.cycle, "phase": "live-resync", **detail})
            return False
        p = pending.get(key)
        if verdict == VERDICT_ADOPTED and p is not None:
            self.ledger.record_ack(key, Ack(kind, self.ns, name, detail["uid"], detail["rv"], detail["digest"], p.gen, self.cycle, "read"))
        elif p is not None:
            self.ledger.record_clear(key, verdict)
        with self._live_lock:
            if verdict == VERDICT_NOT_APPLIED:
                self.live.pop(key, None)
            else:
                self.live[key] = (detail["uid"], detail["rv"])
        return True

    def write_once(self, kind: str, name: str, rng: random.Random) -> None:
        key = object_key(kind, self.ns, name)
        _, pending = self.ledger.snapshot()
        if key in pending and not self._resync(kind, name):
            return
        with self._live_lock:
            cur = self.live.get(key)
        gen = self.ledger.next_gen(key)
        body = build_object(kind, self.ns, name, gen, rng)
        digest = content_digest(kind, body)
        if cur is None:
            method, path, expected_uid, base_rv = "POST", collection_path(kind, self.ns), None, 0
        else:
            method, path, expected_uid, base_rv = "PUT", object_path(kind, self.ns, name), cur[0], cur[1]
            body["metadata"]["uid"] = cur[0]
            body["metadata"]["resourceVersion"] = str(cur[1])
        self.ledger.record_intent(key, method, digest, gen, base_rv, self.cycle)
        req_id = self._enter_inflight()
        req_aborted = False
        try:
            status, obj = self.kube.request(method, path, body, timeout=15.0, on_sent=lambda: self._mark_sent(req_id))
            self._stamp_done(req_id)
        except TRANSPORT_ERRORS:
            self._stamp_done(req_id)
            req_aborted = True
            raise
        finally:
            self._exit_inflight(req_id, aborted=req_aborted)
        # R3 P1-6: response validation runs strictly OUTSIDE the transport path; any
        # parsing/validation error is a protocol violation, never a transport error.
        if 200 <= status < 300:
            try:
                self._accept_2xx(kind, name, key, method, status, obj, expected_uid, base_rv, digest, gen)
            except LedgerIOError:
                raise
            except Exception as e:  # noqa: BLE001 - recorded as a violation, never swallowed
                self.ledger.record_clear(key, "ack-validation-error")
                self.violations.append({
                    "key": key,
                    "verdict": "ack-validation-error",
                    "cycle": self.cycle,
                    "method": method,
                    "status": status,
                    "error": redact_text(f"{type(e).__name__}: {e}", self.secret_values)[:300],
                })
        elif status == 409:
            self._bump("conflicts")
            self._resync(kind, name)
        elif 400 <= status < 500 and status != 429:
            self.ledger.record_clear(key, f"rejected-{status}")
            self.violations.append({
                "key": key,
                "verdict": "unexpected-reject",
                "cycle": self.cycle,
                "error": api_error_summary(status, obj, self.secret_values),
            })
            self._stop.wait(0.2)
        else:
            self._bump("errors")

    def _accept_2xx(
        self,
        kind: str,
        name: str,
        key: str,
        method: str,
        status: int,
        obj: Any,
        expected_uid: str | None,
        base_rv: int,
        digest: str,
        gen: int,
    ) -> None:
        """Validate and record one 200/201 write acknowledgement (outside the transport path, R3 P1-6)."""
        if status not in (200, 201):
            self.ledger.record_clear(key, f"ack-unexpected-2xx-{status}")
            self.violations.append({
                "key": key,
                "verdict": "ack-malformed-body",
                "cycle": self.cycle,
                "method": method,
                "status": status,
            })
            return
        viol, detail = validate_write_response(
            kind, method, expected_uid, base_rv, digest, obj, expected_name=name, expected_ns=self.ns
        )
        if viol is not None:
            self.ledger.record_clear(key, viol)
            self.violations.append({"key": key, "verdict": viol, "cycle": self.cycle, "status": status, **detail})
            return
        ack = Ack(kind, self.ns, name, detail["uid"], detail["rv"], detail["digest"], gen, self.cycle)
        self.ledger.record_ack(key, ack)
        with self._live_lock:
            self.live[key] = (ack.uid, ack.rv)
        self._record_ack_count(kind)


def ensure_namespace(kube: KubeClient, ns: str, attempts: int = 4, secret_values: list[str] | None = None) -> None:
    """Create `ns` (idempotent: 409 AlreadyExists is fine; transport errors are retried)."""
    st = -1
    body: Any = None
    for i in range(attempts):
        try:
            st, body = kube.request("POST", "/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}})
        except TRANSPORT_ERRORS as e:
            st, body = -1, {"message": f"{type(e).__name__}: {e}"}
            time.sleep(0.5 * (i + 1))
            continue
        if st in (200, 201, 409):
            return
        if st < 500 and st != 429:
            break
    raise VerificationError(f"namespace {ns} create failed: {api_error_summary(st, body, secret_values or ())}")


def list_rv(kube: KubeClient, ns: str) -> int:
    st, body = kube.get(f"{collection_path('ConfigMap', ns)}?limit=1")
    if st != 200 or not isinstance(body, dict):
        raise VerificationError(f"list ConfigMaps failed (HTTP {st})")
    return parse_rv((body.get("metadata") or {}).get("resourceVersion"))


def make_fetch(kube: KubeClient) -> Callable[[str, str, str], tuple[int, Any]]:
    def fetch(kind: str, ns: str, name: str) -> tuple[int, Any]:
        last: Exception | None = None
        for _ in range(5):
            try:
                return kube.get(object_path(kind, ns, name), timeout=10.0)
            except TRANSPORT_ERRORS as e:
                last = e
                time.sleep(0.2)
        raise VerificationError(f"GET {kind}/{ns}/{name} failed: {type(last).__name__}")

    return fetch


def write_sequential(
    kube: KubeClient,
    ledger: OracleLedger,
    ns: str,
    count: int,
    seed: int,
    cycle: int,
    live: dict[str, tuple[str, int]],
    secret_values: list[str] | None = None,
) -> dict[str, tuple[str, int]]:
    """`count` acknowledged writes, round-robin over kinds; returns the live (uid, rv) map."""
    load = WriteLoad(kube, ledger, ns, (), 1, 1, seed, cycle, live, secret_values=secret_values)
    rng = random.Random(f"{seed}:{cycle}:sequential")
    kinds = tuple(KINDS)
    i = 0
    while load.acks < count:
        if load.violations:
            raise VerificationError(f"violations during sequential writes: {load.violations[:5]}")
        if i > count * 5:
            raise VerificationError(f"sequential writes made no progress ({load.acks}/{count} acked)")
        kind = kinds[i % len(kinds)]
        load.write_once(kind, f"{kind.lower()}-seq-{(i // len(kinds)) % 3}", rng)
        i += 1
    if load.violations:
        raise VerificationError(f"violations during sequential writes: {load.violations[:5]}")
    return load.live


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Ctx:
    args: argparse.Namespace
    binary: pathlib.Path
    run_dir: pathlib.Path
    pinned_run_dir: PinnedDir
    servers: list[ServerProcess]
    report: dict[str, Any]
    secret_values: list[str] = dataclasses.field(default_factory=list)
    ledgers: list[OracleLedger] = dataclasses.field(default_factory=list)
    kill_state: dict[str, Any] | None = None
    # The running scenario's in-progress result (kept in the report if it aborts fail-fast).
    partial: dict[str, Any] = dataclasses.field(default_factory=dict)

    def ledger(self, label: str) -> OracleLedger:
        led = OracleLedger(self.run_dir / f"{label}-ledger.jsonl", self.pinned_run_dir)
        self.ledgers.append(led)
        return led

    def server(self, label: str, data_dir: pathlib.Path) -> ServerProcess:
        data_pin = pin_data_dir(data_dir, self.pinned_run_dir)
        s = ServerProcess(
            self.binary,
            data_dir,
            self.run_dir,
            label,
            list(self.args.server_arg),
            secret_values=self.secret_values,
            pinned_root=self.pinned_run_dir,
            data_pin=data_pin,
            runtime=getattr(self.args, "runtime", RUNTIME_FAKE),
        )
        self.servers.append(s)
        return s


def _check_post_exit(label: str, s: ServerProcess, failures: list[str]) -> dict[str, Any]:
    post = s.post_exit_checks()
    owned_targets = post.pop("_owned_targets")
    if not post["wal_lock_free"]:
        failures.append(f"{label}: WAL directory flock still held after exit (orphaned lock)")
    if post["orphan_pids"]:
        failures.append(f"{label}: orphan processes after exit: {post['orphan_pids']}")
        surviving = kill_owned_pids(owned_targets)
        if surviving:
            failures.append(f"{label}: owned orphan processes survived SIGKILL: {surviving}")
    return post


# ---------------------------------------------------------------------------
# Real-runtime gate criteria: "containers re-adopted" and "no leaked netns/IP/mount"
# ---------------------------------------------------------------------------


def build_sentinel_pod(ns: str, name: str, image: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": ns, "labels": {"app": "crash-powerloss-sentinel"}},
        "spec": {
            "restartPolicy": "Always",
            "terminationGracePeriodSeconds": 0,
            "containers": [{"name": "sentinel", "image": image}],
        },
    }


def sentinel_identity(obj: Any) -> tuple[dict[str, Any] | None, str]:
    """`(identity, "")` for a Running+Ready pod with started containers, else `(None, reason)`.

    The identity is what a genuine re-adoption must preserve across a server SIGKILL:
    pod UID, pod IP, and per container its containerID, restartCount and startedAt.
    """
    if not isinstance(obj, dict):
        return None, "no-pod-object"
    meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    st = obj.get("status") if isinstance(obj.get("status"), dict) else {}
    uid = meta.get("uid")
    if not isinstance(uid, str) or not uid:
        return None, "missing-uid"
    if st.get("phase") != "Running":
        return None, f"phase={st.get('phase')}"
    conds = st.get("conditions") if isinstance(st.get("conditions"), list) else []
    if not any(isinstance(c, dict) and c.get("type") == "Ready" and c.get("status") == "True" for c in conds):
        return None, "not-ready"
    pod_ip = st.get("podIP")
    if not isinstance(pod_ip, str) or not pod_ip:
        return None, "missing-podIP"
    cstats = st.get("containerStatuses") if isinstance(st.get("containerStatuses"), list) else []
    containers: dict[str, dict[str, Any]] = {}
    for c in cstats:
        if not isinstance(c, dict) or not isinstance(c.get("name"), str):
            return None, "bad-containerStatus"
        cid = c.get("containerID")
        rc = c.get("restartCount")
        running = (c.get("state") or {}).get("running") if isinstance(c.get("state"), dict) else None
        if not isinstance(cid, str) or not cid or not isinstance(rc, int) or isinstance(rc, bool):
            return None, f"container {c['name']}: missing containerID/restartCount"
        if c.get("ready") is not True or not isinstance(running, dict):
            return None, f"container {c['name']}: not running+ready"
        containers[c["name"]] = {"container_id": cid, "restart_count": rc, "started_at": running.get("startedAt")}
    if not containers:
        return None, "no-containerStatuses"
    return {"uid": uid, "pod_ip": pod_ip, "containers": containers}, ""


def readoption_mismatch(base: dict[str, Any], obj: Any) -> str | None:
    """Any observed divergence from the pre-crash identity, even on a not-yet-Ready pod."""
    if not isinstance(obj, dict):
        return "pod-missing"
    meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    st = obj.get("status") if isinstance(obj.get("status"), dict) else {}
    if meta.get("uid") != base["uid"]:
        return f"uid {meta.get('uid')} != {base['uid']}"
    if st.get("podIP") and st.get("podIP") != base["pod_ip"]:
        return f"podIP {st.get('podIP')} != {base['pod_ip']}"
    for c in st.get("containerStatuses") or []:
        if not isinstance(c, dict):
            continue
        want = base["containers"].get(c.get("name"))
        if want is None:
            return f"unexpected container {c.get('name')}"
        if c.get("containerID") and c.get("containerID") != want["container_id"]:
            return f"container {c.get('name')}: containerID {c.get('containerID')} != {want['container_id']} (restarted, not re-adopted)"
        rc = c.get("restartCount")
        if isinstance(rc, int) and rc != want["restart_count"]:
            return f"container {c.get('name')}: restartCount {rc} != {want['restart_count']}"
        running = (c.get("state") or {}).get("running") if isinstance(c.get("state"), dict) else None
        if isinstance(running, dict) and running.get("startedAt") != want["started_at"]:
            return f"container {c.get('name')}: startedAt {running.get('startedAt')} != {want['started_at']}"
    return None


def _under(path: bytes, roots: list[bytes]) -> bool:
    return any(path == r or path.startswith(r.rstrip(b"/") + b"/") for r in roots)


def snapshot_runtime_resources(
    leak_paths: Iterable[pathlib.Path],
    mount_scopes: Iterable[pathlib.Path] = (),
    mountinfo: bytes | None = None,
    depth: int = LEAK_SCAN_DEPTH,
) -> dict[str, list[str]]:
    """Host netns / IPAM / CNI-result / pod-dir entries and runtime mounts (pre-sorted).

    An unreadable leak path raises (a leak check that cannot look never passes).
    """
    entries: set[str] = set()
    seen_roots: set[str] = set()
    roots = [pathlib.Path(p) for p in leak_paths]
    for root in roots:
        try:
            real = os.path.realpath(root)
        except OSError:
            real = str(root)
        if real in seen_roots:
            continue
        seen_roots.add(real)

        def walk(d: str, rel: str, level: int) -> None:
            try:
                it = list(os.scandir(d))
            except FileNotFoundError:
                return
            except OSError as e:
                raise VerificationError(f"leak check cannot read {d}: {type(e).__name__}: {e}") from e
            for ent in it:
                r = f"{rel}/{ent.name}" if rel else ent.name
                entries.add(f"{real}/{r}")
                if level + 1 < depth and ent.is_dir(follow_symlinks=False):
                    walk(ent.path, r, level + 1)

        walk(real, "", 0)
    if mountinfo is None:
        mountinfo = pathlib.Path("/proc/self/mountinfo").read_bytes()
    scope_b = [os.fsencode(os.path.realpath(p)) for p in [*roots, *mount_scopes]]
    mounts: set[str] = set()
    for _mid, _pid, mnt_point, fstype in parse_mountinfo_bytes(mountinfo):
        if _under(mnt_point, scope_b):
            mounts.add(f"{fstype.decode(errors='replace')}:{os.fsdecode(mnt_point)}")
    return {"entries": sorted(entries), "mounts": sorted(mounts)}


_CNI_HOST_LOCAL_META_RE = re.compile(r"^(.*/cni/networks/[^/]+)/(lock|last_reserved_ip\.[0-9]+)$")
_CNI_HOST_LOCAL_DIR_RE = re.compile(r"^(.*/cni/networks/[^/]+)$")


def _filter_cni_host_local_bookkeeping(new_entries: set[str], cur_entries: set[str]) -> set[str]:
    """Ignore ONLY CNI host-local's persistent `lock` and `last_reserved_ip.<N>` bookkeeping files.

    Any leftover per-IP lease file (e.g. `10.244.0.2`) or unexpected file in a CNI network dir
    is NEVER ignored and still fails the leak check.
    """
    filtered = {e for e in new_entries if not _CNI_HOST_LOCAL_META_RE.match(e)}
    out: set[str] = set()
    for e in filtered:
        m = _CNI_HOST_LOCAL_DIR_RE.match(e)
        if m:
            prefix = e + "/"
            children = [c for c in cur_entries if c.startswith(prefix)]
            if children and all(_CNI_HOST_LOCAL_META_RE.match(c) for c in children):
                continue
        out.add(e)
    return out


def resource_leaks(base: dict[str, list[str]], cur: dict[str, list[str]]) -> list[str]:
    """Entries / mounts present now but absent from `base` (each is a leaked resource)."""
    cur_entries = set(cur.get("entries", ()))
    new_entries = _filter_cni_host_local_bookkeeping(cur_entries - set(base.get("entries", ())), cur_entries)
    out = [f"entry:{e}" for e in sorted(new_entries)]
    out += [f"mount:{m}" for m in sorted(set(cur.get("mounts", ())) - set(base.get("mounts", ())))]
    return out


class RuntimeChecker:
    """Sentinel-pod re-adoption + netns/IP/mount leak checks across every kill cycle (`--runtime real`)."""

    def __init__(
        self,
        ns: str,
        image: str,
        leak_paths: list[pathlib.Path],
        mount_scopes: list[pathlib.Path],
        ready_timeout: float,
        settle: float,
        snapshot: Callable[[], dict[str, list[str]]] | None = None,
    ) -> None:
        self.ns = ns
        self.image = image
        self.name = SENTINEL_POD_NAME
        self.path = f"/api/v1/namespaces/{ns}/pods/{SENTINEL_POD_NAME}"
        self.ready_timeout = ready_timeout
        self.settle = settle
        self._snapshot = snapshot or (lambda: snapshot_runtime_resources(leak_paths, mount_scopes))
        self.identity: dict[str, Any] | None = None
        self.baseline: dict[str, list[str]] | None = None
        self.steady: dict[str, list[str]] | None = None
        self.state: dict[str, Any] = {
            "runtime": RUNTIME_REAL,
            "sentinel_pod": f"Pod/{ns}/{SENTINEL_POD_NAME}",
            "sentinel_image": image,
            "leak_paths": [str(p) for p in leak_paths],
            "readoption_checks": 0,
            "readoption_verified": False,
            "leak_checks": 0,
            "leaks": [],
            "leak_checks_verified": False,
            "teardown_leak_free": False,
        }

    def _violate(self, cycle: int, verdict: str, expected: Any, observed: Any) -> RuntimeViolation:
        viol = {"key": self.state["sentinel_pod"], "verdict": verdict, "cycle": cycle, "expected": expected, "observed": observed}
        if verdict == "leaked-resource":
            self.state["leaks"] = list(observed)
        e = RuntimeViolation("kill runtime", viol, self.state)
        log(f"RUNTIME VIOLATION (fail fast): {e}")
        return e

    def _get(self, kube: KubeClient) -> tuple[int, Any]:
        for _ in range(5):
            try:
                return kube.get(self.path, timeout=10.0)
            except TRANSPORT_ERRORS:
                time.sleep(0.2)
        return -1, None

    def wait_default_service_account(self, kube: KubeClient) -> None:
        """Block (<= ready_timeout) until `ServiceAccount/default` exists in `self.ns`.

        A just-started apiserver materializes the namespace's default ServiceAccount
        asynchronously; a pod create that races it is rejected by ServiceAccount
        admission (a spurious 403/400 right after startup). Transport errors, 404 and
        transient 429/5xx are retried; any other status fails at once."""
        path = f"/api/v1/namespaces/{self.ns}/serviceaccounts/default"
        deadline = time.monotonic() + self.ready_timeout
        last = ""
        while True:
            try:
                st, body = kube.get(path, timeout=10.0)
            except TRANSPORT_ERRORS as e:
                last = f"transport error: {type(e).__name__}"
            else:
                if st == 200:
                    return
                if st != 404 and st != 429 and st < 500:
                    raise VerificationError(f"ServiceAccount/default lookup failed: {api_error_summary(st, body)}")
                last = f"HTTP {st}"
            if time.monotonic() >= deadline:
                raise VerificationError(
                    f"ServiceAccount/default never appeared in namespace {self.ns} within {self.ready_timeout}s ({last})"
                )
            time.sleep(0.25)

    def setup(self, kube: KubeClient) -> None:
        """Baseline (no pod) -> wait ServiceAccount/default -> create sentinel -> wait
        Running+Ready -> steady-state snapshot."""
        self.baseline = self._snapshot()
        self.wait_default_service_account(kube)
        st, body = kube.request("POST", f"/api/v1/namespaces/{self.ns}/pods", build_sentinel_pod(self.ns, self.name, self.image))
        if st not in (200, 201):
            raise VerificationError(f"sentinel pod create failed: {api_error_summary(st, body)}")
        deadline = time.monotonic() + self.ready_timeout
        reason = ""
        while time.monotonic() < deadline:
            st, obj = self._get(kube)
            if st == 200:
                ident, reason = sentinel_identity(obj)
                if ident is not None:
                    self.identity = ident
                    break
            time.sleep(0.5)
        if self.identity is None:
            raise VerificationError(f"sentinel pod never became Running+Ready under the real runtime: {reason}")
        self.state["sentinel_identity"] = self.identity
        self.steady = self._snapshot()
        log(f"runtime real: sentinel {self.state['sentinel_pod']} ready, pod IP {self.identity['pod_ip']}")

    def verify_after_restart(self, kube: KubeClient, cycle: int, settle: float | None = None) -> None:
        """Fail fast unless the SAME containers are re-adopted (never restarted) and nothing leaked."""
        if self.identity is None or self.steady is None:
            raise VerificationError("internal: runtime checker used before setup")
        deadline = time.monotonic() + self.ready_timeout
        ready_since: float | None = None
        settle = self.settle if settle is None else settle
        reason = ""
        while True:
            st, obj = self._get(kube)
            if st == 404:
                raise self._violate(cycle, "sentinel-pod-lost", self.identity, {"status": 404})
            if st == 200:
                bad = readoption_mismatch(self.identity, obj)
                if bad is not None:
                    raise self._violate(cycle, "container-not-readopted", self.identity, bad)
                ident, reason = sentinel_identity(obj)
                if ident is not None:
                    ready_since = ready_since if ready_since is not None else time.monotonic()
                    if time.monotonic() - ready_since >= settle:
                        break
                else:
                    ready_since = None
            else:
                reason = f"HTTP {st}"
            if time.monotonic() >= deadline:
                raise self._violate(cycle, "sentinel-not-ready", self.identity, reason or "timeout")
            time.sleep(0.25)
        self.state["readoption_checks"] += 1
        leaks = resource_leaks(self.steady, self._snapshot())
        if leaks:
            raise self._violate(cycle, "leaked-resource", "steady-state set", leaks)
        self.state["leak_checks"] += 1

    def teardown(self, kube: KubeClient, cycle: int) -> None:
        """Delete the sentinel; every netns / IPAM / mount entry must return to the pre-pod baseline."""
        if self.baseline is None:
            raise VerificationError("internal: runtime checker teardown before setup")
        st, body = kube.request("DELETE", f"{self.path}?gracePeriodSeconds=0")
        if st not in (200, 202, 404):
            raise VerificationError(f"sentinel pod delete failed: {api_error_summary(st, body)}")
        deadline = time.monotonic() + self.ready_timeout
        leaks: list[str] = []
        while True:
            st, _ = self._get(kube)
            leaks = resource_leaks(self.baseline, self._snapshot())
            if st == 404 and not leaks:
                break
            if time.monotonic() >= deadline:
                raise self._violate(cycle, "leaked-resource", "pre-pod baseline after delete", leaks or [f"pod still present (HTTP {st})"])
            time.sleep(0.5)
        self.state["teardown_leak_free"] = True

    def finalize(self, kill_cycles: int) -> dict[str, Any]:
        self.state["readoption_verified"] = self.state["readoption_checks"] >= kill_cycles > 0
        self.state["leak_checks_verified"] = (
            self.state["leak_checks"] >= kill_cycles > 0 and not self.state["leaks"] and self.state["teardown_leak_free"]
        )
        return dict(self.state)


def _verify_restart(
    label: str,
    kube: KubeClient,
    ledger: OracleLedger,
    ns: str,
    cycle: int,
    rv_floor: int,
    failures: list[str],
    pinned_root: PinnedDir | None = None,
) -> dict[str, Any]:
    """Verify recovery after a restart; FAILS FAST on the first lost/divergent acked write.

    Never continues past a violation: the first lost / UID / RV / content / status
    divergence (or a server list-RV regression) raises `DurabilityViolation` with the
    exact key, cycle and expected vs observed values, which aborts the run.
    """
    try:
        res = verify_recovered(ledger, make_fetch(kube), cycle, pinned_root=pinned_root, fail_fast=True, label=label)
    except DurabilityViolation as e:
        e.prior_failures = [*failures, *e.prior_failures]
        raise
    lrv = list_rv(kube, ns)
    if lrv < rv_floor:
        failures.append(f"{label}: server list RV regressed after restart ({lrv} < {rv_floor})")
        viol = {
            "key": f"<list ConfigMap/{ns}>",
            "verdict": "list-rv-regression",
            "cycle": cycle,
            "expected": {"status": 200, "rv_min": rv_floor},
            "observed": {"status": 200, "rv": lrv},
        }
        log(f"DURABILITY VIOLATION (fail fast): {format_violation(label, viol)}")
        raise DurabilityViolation(label, viol, failures)
    if res["violations"]:  # unreachable with fail_fast=True; never swallow one regardless
        raise DurabilityViolation(label, res["violations"][0], failures)
    lost = 0
    durability_violations = 0
    return {
        "verify": {k: v for k, v in res.items() if k != "live"},
        "list_rv": lrv,
        "live": res["live"],
        "lost": lost,
        "durability_violations": durability_violations,
    }


def _runtime_restart_check(
    rt: RuntimeChecker, kube: KubeClient, cycle: int, failures: list[str], settle: float | None = None
) -> None:
    try:
        rt.verify_after_restart(kube, cycle, settle=settle)
    except RuntimeViolation as e:
        e.prior_failures = list(failures)
        raise


def scenario_kill(ctx: Ctx) -> dict[str, Any]:
    a = ctx.args
    data_dir = ctx.run_dir / "kill-data"
    s = ctx.server("kill", data_dir)
    ledger = ctx.ledger("kill")
    failures: list[str] = []
    cycles: list[dict[str, Any]] = []
    live: dict[str, tuple[str, int]] = {}
    rv_floor = 0
    precrash_watch_rv = 0
    lost = 0
    durability_violations = 0
    total_acks_by_kind: dict[str, int] = {k: 0 for k in KINDS}
    ctx.partial = {"cycles": cycles}
    rt: RuntimeChecker | None = None
    if a.runtime == RUNTIME_REAL:
        rt = RuntimeChecker(
            a.namespace, a.sentinel_image, list(a.leak_path or [pathlib.Path(x) for x in DEFAULT_LEAK_PATHS]),
            [data_dir], a.sentinel_ready_timeout, a.sentinel_settle,
        )
    for cycle in range(a.kill_cycles):
        s.start()
        kube = s.require_ready(a.ready_timeout)
        rec: dict[str, Any] = {"cycle": cycle}
        if cycle == 0:
            ensure_namespace(kube, a.namespace, secret_values=ctx.secret_values)
            if rt is not None:
                rt.setup(kube)
        else:
            v = _verify_restart("kill", kube, ledger, a.namespace, cycle, rv_floor, failures, pinned_root=ctx.pinned_run_dir)
            if rt is not None:
                _runtime_restart_check(rt, kube, cycle, failures)
            live = v.pop("live")
            lost += v["lost"]
            durability_violations += v["durability_violations"]
            rec.update(v)
            rv_floor = max(rv_floor, v["list_rv"])
        load = WriteLoad(
            kube, ledger, a.namespace, tuple(KINDS), a.writers_per_kind, a.keys_per_writer,
            a.seed, cycle, live, secret_values=ctx.secret_values,
        )
        try:
            # R6 P1-12: started INSIDE the protected block so an interrupt during startup
            # (e.g. SIGINT between two thread starts) still stops and joins every writer.
            load.start()
            deadline = time.monotonic() + a.cycle_ack_timeout
            kind_grace_deadline: float | None = None
            while time.monotonic() < deadline and s.alive() and load.fatal_error is None:
                if load.acks >= a.min_acks_per_cycle:
                    cur_by_kind = load.snapshot_acks_by_kind()
                    if all(cur_by_kind.get(k, 0) > 0 for k in KINDS):
                        break
                    if kind_grace_deadline is None:
                        kind_grace_deadline = min(deadline, time.monotonic() + 2.0)
                    elif time.monotonic() >= kind_grace_deadline:
                        break
                time.sleep(0.02)
            if load.fatal_error is not None:
                raise load.fatal_error
            if load.acks < a.min_acks_per_cycle:
                raise VerificationError(f"kill cycle {cycle}: only {load.acks} acks before timeout\n{s.log_tail()}")
            # P1-7: capture pre-crash watch cursor strictly BEFORE dwell & SIGKILL (never overwritten post-restart).
            precrash_watch_rv = list_rv(kube, a.namespace)
            if "watch" in a.scenarios and cycle == a.kill_cycles - 1:
                # R4 P1-9: the combined kill,watch resume oracle needs >= 1 acknowledged
                # ConfigMap write committed after this cursor and strictly before SIGKILL.
                rec["precrash_history_acks"] = await_post_cursor_acks(
                    ledger, "ConfigMap", a.namespace, precrash_watch_rv, a.cycle_ack_timeout,
                    lambda: load.fatal_error is not None or not s.alive(),
                )
                if rec["precrash_history_acks"] <= 0:
                    failures.append(
                        f"kill cycle {cycle}: no acknowledged ConfigMap update after the pre-crash watch cursor "
                        f"{precrash_watch_rv} before SIGKILL (watch resume history oracle empty)"
                    )
            time.sleep(random.Random(f"{a.seed}:dwell:{cycle}").uniform(a.dwell_min, a.dwell_max))
            if load.fatal_error is not None:
                raise load.fatal_error
            # P1-3 & P1-4: actively catch concurrent in-flight writes and hold ledger lock across kill boundary + SIGKILL.
            kill_deadline = time.monotonic() + min(2.0, a.cycle_ack_timeout)
            inflight = 0
            while True:
                rem = kill_deadline - time.monotonic()
                if rem > 0:
                    load.wait_for_inflight(min(0.2, rem))
                if load.fatal_error is not None:
                    raise load.fatal_error
                inflight, killed = ledger.try_kill_boundary(
                    cycle,
                    lambda: load.sent_inflight,
                    lambda: load.dispatch_kill(s.send_sigkill),
                    require_inflight=(time.monotonic() < kill_deadline),
                )
                if killed:
                    break
                time.sleep(0.005)
            rc = s.wait_exit()
        finally:
            # R5 P1-12: EVERY started load is stopped and its writers JOINED, whatever ended the
            # cycle (SIGINT during cursor collection, timeouts, ...): no writer outlives run().
            load.stop()
        if load.fatal_error is not None:
            raise load.fatal_error
        live = load.live
        rv_floor = max(rv_floor, ledger.max_acked_rv)
        cycle_acks_by_kind = load.snapshot_acks_by_kind()
        for k, cnt in cycle_acks_by_kind.items():
            total_acks_by_kind[k] = total_acks_by_kind.get(k, 0) + cnt
        post = _check_post_exit(f"kill cycle {cycle}", s, failures)
        if rc != -signal.SIGKILL:
            failures.append(f"kill cycle {cycle}: server exit status {rc}, expected -SIGKILL")
        for viol in load.violations:
            failures.append(f"kill cycle {cycle}: live {viol['verdict']} {viol['key']}")
            if viol["verdict"].startswith("ack-") or viol["verdict"] in VIOLATIONS:
                durability_violations += 1
        # R5 P1-6: gate fields come from the POST-JOIN accounting, never the dispatch snapshot.
        kill_fields = load.finalize_kill(inflight)
        rec.update(
            acks=load.acks,
            acks_by_kind=cycle_acks_by_kind,
            **kill_fields,
            precrash_watch_rv=precrash_watch_rv,
            conflicts=load.conflicts,
            transport_errors=load.errors,
            exit_status=rc,
            **post,
        )
        cycles.append(rec)
        log(f"kill cycle {cycle + 1}/{a.kill_cycles}: {load.acks} acks, {kill_fields['inflight_at_kill']} in flight at SIGKILL")
    s.start()
    kube = s.require_ready(a.ready_timeout)
    final = _verify_restart("kill", kube, ledger, a.namespace, a.kill_cycles, rv_floor, failures, pinned_root=ctx.pinned_run_dir)
    if rt is not None:
        _runtime_restart_check(rt, kube, a.kill_cycles, failures, settle=max(a.sentinel_final_settle, a.sentinel_settle))
        try:
            rt.teardown(kube, a.kill_cycles)
        except RuntimeViolation as e:
            e.prior_failures = list(failures)
            raise
        runtime_checks = rt.finalize(len(cycles))
    else:
        runtime_checks = {"runtime": RUNTIME_FAKE, "readoption_verified": False, "leak_checks_verified": False}
    live = final.pop("live")
    lost += final["lost"]
    durability_violations += final["durability_violations"]
    rv_floor = max(rv_floor, final["list_rv"])
    # P1-7: preserve pre-crash watch cursor captured BEFORE SIGKILL (never overwritten with final list_rv).
    ctx.kill_state = {
        "server": s,
        "kube": kube,
        "ledger": ledger,
        "rv_floor": rv_floor,
        "precrash_watch_rv": precrash_watch_rv,
        "live": live,
    }
    failures.extend(check_kill_workload_coverage(cycles, total_acks_by_kind))
    for r in ledger.ack_rv_regressions:
        failures.append(f"kill: server acknowledged {r['key']} at rv {r['rv']} below/equal to its earlier ack rv {r['previous_rv']}")
        durability_violations += 1
    for u in ledger.ack_uid_changes:
        failures.append(f"kill: server changed UID for {u['key']} from {u['previous_uid']} to {u['uid']}")
        durability_violations += 1
    acked, pending = ledger.snapshot()
    kills_under_write_load, idle_kills = kill_load_summary(cycles)
    recovery_ok = durability_violations == 0 and lost == 0
    return {
        "passed": not failures,
        "failures": failures,
        "lost_acknowledged_writes": lost,
        "durability_violations": durability_violations,
        "recovery_verified": recovery_ok,
        "readback_status": "verified" if recovery_ok else "violations",
        "kill_cycles": len(cycles),
        "kills_under_write_load": kills_under_write_load,
        "idle_kills": idle_kills,
        "total_acks": ledger.total_acks,
        "acks_by_kind": total_acks_by_kind,
        "acked_keys": len(acked),
        "unresolved_pending": len(pending),
        "max_acked_rv": ledger.max_acked_rv,
        "precrash_watch_rv": precrash_watch_rv,
        "cycles_with_inflight_at_kill": kills_under_write_load,
        "final_recovery": final,
        "cycles": cycles,
        "ack_rv_regressions": ledger.ack_rv_regressions,
        "ack_uid_changes": ledger.ack_uid_changes,
        "runtime_checks": runtime_checks,
    }


def _collect_events(w: WatchStream, until: Callable[[list[dict[str, Any]]], bool], timeout: float) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not until(events):
        ev = w.next_event(max(0.05, deadline - time.monotonic()))
        if ev is None:
            break
        events.append(ev)
    return events


def check_watch_sequence(
    events: list[dict[str, Any]],
    start_rv: int,
    name: str,
    expected: list[tuple[str, int, str]],
    secret_values: Iterable[str] = (),
) -> list[str]:
    """Probe events must match `expected` (type, rv or 0 for any, uid) with strictly increasing RVs > start_rv."""
    errs: list[str] = []
    last = start_rv
    probe: list[dict[str, Any]] = []
    for ev in events:
        if ev.get("type") == "BOOKMARK":
            continue
        if ev.get("type") == "ERROR":
            errs.append(f"watch ERROR event: {api_error_summary(0, ev.get('object'), secret_values)}")
            continue
        meta = (ev.get("object") or {}).get("metadata") or {}
        rv = parse_rv(meta.get("resourceVersion"))
        if rv <= last:
            errs.append(f"watch event {ev.get('type')} rv={rv} not > {last}")
        last = max(last, rv)
        if meta.get("name") == name:
            probe.append(ev)
    got = [(ev["type"], parse_rv(ev["object"]["metadata"]["resourceVersion"]), ev["object"]["metadata"].get("uid")) for ev in probe]
    if len(got) != len(expected):
        errs.append(f"watch probe events {[g[0] for g in got]} != {[e[0] for e in expected]}")
        return errs
    for (gt, grv, guid), (et, erv, euid) in zip(got, expected):
        if gt != et or guid != euid or (erv and grv != erv):
            errs.append(f"watch event mismatch: got {(gt, grv, guid)} expected {(et, erv, euid)}")
    return errs


def check_watch_resume(
    status: int,
    events: list[dict[str, Any]],
    precrash_rv: int,
    probe_name: str,
    expected_probe: list[tuple[str, int, str]],
    secret_values: Iterable[str] = (),
    required_history: Iterable[RequiredWatchEvent] = (),
) -> tuple[str, list[str]]:
    """Validate resumed watch from pre-crash cursor: explicit 410 Gone OR ordered post-cursor events (P1-7).

    R3 P1-8: an HTTP 200 resume must ALSO replay every acknowledged pre-crash
    write committed after the cursor (`required_history`); a server that silently
    drops pre-crash history and only streams post-restart events fails.
    R4 P1-9: an HTTP 200 resume with NO required pre-crash history proves nothing
    about pre-crash replay and fails (`streamed-no-history-oracle`).
    R4 P1-10: each required write is matched against ONE event on EVERY field
    (type, kind, apiVersion, namespace, name, uid, rv, payload digest).
    """
    required = list(required_history)
    if status == 410:
        return "http-410", []
    if status != 200:
        return f"http-{status}", [f"watch resume from pre-crash rv {precrash_rv}: HTTP {status}"]
    errs = [e for e in events if e.get("type") == "ERROR"]
    if errs:
        if (errs[0].get("object") or {}).get("code") == 410:
            return "expired-410", []
        return "error", [f"watch resume returned ERROR: {api_error_summary(0, errs[0].get('object'), secret_values)}"]
    if not events:
        return "empty-stream", [
            f"watch resume from pre-crash rv {precrash_rv} streamed 0 events despite known post-cursor mutations"
        ]
    seq_errs = check_watch_sequence(events, precrash_rv, probe_name, expected_probe, secret_values)
    if seq_errs:
        return "streamed-invalid", [f"watch resume from pre-crash rv {precrash_rv}: {e}" for e in seq_errs]
    if not required:
        return "streamed-no-history-oracle", [
            f"watch resume from pre-crash rv {precrash_rv} (HTTP 200): no acknowledged pre-crash ConfigMap "
            "update after the cursor to verify replay against (history_required=0)"
        ]
    missing: list[tuple[RequiredWatchEvent, list[str]]] = []
    for req in required:
        near = [watch_event_mismatch(ev, req) for ev in events]
        if None not in near:
            missing.append((req, sorted({m for m in near if m is not None})))
    if missing:
        return "streamed-missing-history", [
            f"watch resume from pre-crash rv {precrash_rv} (HTTP 200) skipped {len(missing)} acknowledged "
            f"pre-crash update(s) committed after the cursor: "
            f"{[(r.type, r.name, r.rv) for r, _m in missing[:5]]}"
        ]
    return "streamed", []


def scenario_watch(ctx: Ctx) -> dict[str, Any]:
    a = ctx.args
    failures: list[str] = []
    st = ctx.kill_state
    standalone_crash = False
    precrash_kill_rc: int | None = None
    if st is None:
        # Standalone watch establishes its own pre-crash seed + SIGKILL crash + recovery cycle
        # so post-crash watch resume is always exercised (never silently skipped).
        standalone_crash = True
        s = ctx.server("watch", ctx.run_dir / "watch-data")
        ledger = ctx.ledger("watch")
        s.start()
        kube = s.require_ready(a.ready_timeout)
        ensure_namespace(kube, a.namespace, secret_values=ctx.secret_values)
        seed_count = max(4, min(a.sequential_writes, 8))
        live = write_sequential(kube, ledger, a.namespace, seed_count, a.seed, 0, {}, secret_values=ctx.secret_values)
        precrash_rv = list_rv(kube, a.namespace)
        # Acknowledged ConfigMap update(s) between the cursor and SIGKILL (R3 P1-8 resume oracle).
        write_sequential(kube, ledger, a.namespace, 2, a.seed, 1, live, secret_values=ctx.secret_values)
        ledger.record_kill_boundary(0, lambda: 0, s.send_sigkill)
        precrash_kill_rc = s.wait_exit()
        if precrash_kill_rc != -signal.SIGKILL:
            failures.append(f"watch standalone pre-crash: exit status {precrash_kill_rc}, expected -SIGKILL")
        _check_post_exit("watch standalone pre-crash", s, failures)
        s.start()
        kube = s.require_ready(a.ready_timeout)
        _verify_restart(
            "watch standalone", kube, ledger, a.namespace, 1, ledger.max_acked_rv, failures, pinned_root=ctx.pinned_run_dir
        )
    else:
        s, kube, precrash_rv = st["server"], st["kube"], st["precrash_watch_rv"]
        ledger = st["ledger"]
    ns = a.namespace
    # R3 P1-8: every acknowledged ConfigMap write committed after the pre-crash cursor
    # (all strictly before the final SIGKILL) must be replayed by an HTTP 200 resume.
    required_history = ledger.acks_after("ConfigMap", ns, precrash_rv) if precrash_rv > 0 else []
    # R4 P1-9: standalone AND combined kill,watch both require >= 1 acknowledged
    # post-cursor pre-crash ConfigMap write, whatever the resume answers (200 or 410).
    if precrash_rv > 0 and not required_history:
        failures.append(
            f"watch ({'standalone' if standalone_crash else 'after kill'}): no acknowledged ConfigMap update "
            "committed after the pre-crash cursor before SIGKILL (history_required=0)"
        )
    rv0 = list_rv(kube, ns)
    path = f"{collection_path('ConfigMap', ns)}?watch=1&resourceVersion={rv0}&timeoutSeconds=30"
    w = WatchStream(kube, path, timeout=30)
    if w.status != 200:
        raise VerificationError(f"watch from rv {rv0} failed: HTTP {w.status}")
    name = "watch-probe"
    try:
        cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": ns}, "data": {"v": "1"}}
        s1, c1 = kube.request("POST", collection_path("ConfigMap", ns), cm)
        if s1 != 201:
            raise VerificationError(f"watch probe create failed: {api_error_summary(s1, c1, ctx.secret_values)}")
        uid, rv1 = c1["metadata"]["uid"], parse_rv(c1["metadata"]["resourceVersion"])
        c1["data"] = {"v": "2"}
        s2, c2 = kube.request("PUT", object_path("ConfigMap", ns, name), c1)
        if s2 != 200:
            raise VerificationError(f"watch probe update failed: {api_error_summary(s2, c2, ctx.secret_values)}")
        rv2 = parse_rv(c2["metadata"]["resourceVersion"])
        s3, c3 = kube.request("DELETE", object_path("ConfigMap", ns, name))
        if s3 not in (200, 202):
            raise VerificationError(f"watch probe delete failed: {api_error_summary(s3, c3, ctx.secret_values)}")
        rv3 = 0
        if isinstance(c3, dict) and isinstance(c3.get("metadata"), dict):
            rv3 = strict_rv(c3["metadata"].get("resourceVersion")) or 0
        events = _collect_events(
            w, lambda evs: any(e.get("type") == "DELETED" and (e.get("object") or {}).get("metadata", {}).get("name") == name for e in evs), 15.0
        )
    finally:
        w.close()
    expected_probe = [("ADDED", rv1, uid), ("MODIFIED", rv2, uid), ("DELETED", rv3, uid)]
    failures += check_watch_sequence(events, rv0, name, expected_probe, ctx.secret_values)
    if (s3_get := kube.get(object_path("ConfigMap", ns, name))[0]) != 404:
        failures.append(f"deleted watch probe still readable (HTTP {s3_get})")

    resume: dict[str, Any] = {"from_rv": precrash_rv, "history_required": len(required_history)}
    if precrash_rv <= 0:
        resume["outcome"] = "missing-precrash-cursor"
        failures.append(f"watch: missing pre-crash cursor (from_rv={precrash_rv}); post-crash watch resume not exercised")
    else:
        wr = WatchStream(kube, f"{collection_path('ConfigMap', ns)}?watch=1&resourceVersion={precrash_rv}&timeoutSeconds=2", timeout=10)
        try:
            evs: list[dict[str, Any]] = []
            if wr.status == 200:
                evs = _collect_events(
                    wr,
                    lambda cur: any(
                        e.get("type") == "ERROR"
                        or (e.get("type") == "DELETED" and (e.get("object") or {}).get("metadata", {}).get("name") == name)
                        for e in cur
                    ),
                    4.0,
                )
            resume_outcome, resume_errs = check_watch_resume(
                wr.status, evs, precrash_rv, name, expected_probe, ctx.secret_values, required_history
            )
            resume["outcome"] = resume_outcome
            resume["events"] = len(evs)
            failures.extend(resume_errs)
        finally:
            wr.close()

    crud_name = "crud-probe"
    sec = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": crud_name, "namespace": ns}, "type": "Opaque", "data": {"k": "djE="}}
    sp = object_path("Secret", ns, crud_name)
    c_post, o = kube.request("POST", collection_path("Secret", ns), sec)
    c_get, g = kube.get(sp)
    crud_ok = c_post == 201 and c_get == 200 and (g or {}).get("data") == {"k": "djE="}
    if crud_ok:
        o["data"] = {"k": "djI="}
        c_put, _ = kube.request("PUT", sp, o)
        c_get2, g2 = kube.get(sp)
        c_del, _ = kube.request("DELETE", sp)
        c_gone, _ = kube.get(sp)
        crud_ok = c_put == 200 and c_get2 == 200 and (g2 or {}).get("data") == {"k": "djI="} and c_del in (200, 202) and c_gone == 404
    if not crud_ok:
        failures.append("fresh Secret CRUD after recovery failed")

    rc = s.sigterm(a.shutdown_timeout)
    if rc != 0:
        failures.append(f"SIGTERM shutdown exit status {rc}, expected 0")
    post = _check_post_exit("watch shutdown", s, failures)
    return {
        "passed": not failures,
        "failures": failures,
        "standalone_crash_recovery": standalone_crash,
        "precrash_kill_exit_status": precrash_kill_rc,
        "watch_from_rv": rv0,
        "watch_events": len(events),
        "resume": resume,
        "crud_ok": crud_ok,
        "sigterm_exit_status": rc,
        **post,
    }


def scenario_torn_tail(ctx: Ctx) -> dict[str, Any]:
    a = ctx.args
    failures: list[str] = []
    s = ctx.server("torn-tail", ctx.run_dir / "torn-tail-data")
    ledger = ctx.ledger("torn-tail")
    s.start()
    kube = s.require_ready(a.ready_timeout)
    ensure_namespace(kube, a.namespace, secret_values=ctx.secret_values)
    live = write_sequential(kube, ledger, a.namespace, a.sequential_writes, a.seed, 0, {}, secret_values=ctx.secret_values)
    ledger.record_kill_boundary(0, lambda: 0, s.send_sigkill)
    rc = s.wait_exit()
    if rc != -signal.SIGKILL:
        failures.append(f"torn-tail: exit status {rc}, expected -SIGKILL")
    _check_post_exit("torn-tail pre-injection", s, failures)
    before = wal_summary(s.wal_dir, pinned_root=s.data_root)
    inj = inject_torn_tail(s.wal_dir, pinned_root=s.data_root)
    log(f"torn-tail: injected {inj['written_bytes']}/{inj['frame_len']} bytes at {inj['segment']}@{inj['offset']}")
    s.start()
    outcome, kube2 = s.wait_ready(a.ready_timeout)
    result: dict[str, Any] = {
        "wal_before": before,
        "injection": inj,
        "restart": outcome,
        "followup_restart": None,
        "recovery_verified": False,
        "readback_status": "failed",
        "lost_acknowledged_writes": 0,
        "durability_violations": 0,
    }
    ctx.partial = result
    if kube2 is None:
        failures.append(f"torn-tail: server did not recover from a torn trailing frame ({outcome}):\n{s.log_tail()}")
        s.cleanup()
    else:
        v = _verify_restart("torn-tail", kube2, ledger, a.namespace, 1, ledger.max_acked_rv, failures, pinned_root=ctx.pinned_run_dir)
        live = v.pop("live")
        total_lost = v.pop("lost")
        total_dur_viol = v.pop("durability_violations")
        result["recovery"] = v
        followup_count = max(4, a.sequential_writes // 4)
        write_sequential(kube2, ledger, a.namespace, followup_count, a.seed, 1, live, secret_values=ctx.secret_values)
        result["post_recovery_acks"] = ledger.total_acks
        rv_after_followup = max(ledger.max_acked_rv, list_rv(kube2, a.namespace))
        rc2 = s.sigterm(a.shutdown_timeout)
        if rc2 != 0:
            failures.append(f"torn-tail: SIGTERM exit status {rc2}, expected 0")
        result["sigterm_exit_status"] = rc2
        _check_post_exit("torn-tail post-followup-shutdown", s, failures)
        # P1-10: restart ONCE MORE and read back the entire follow-up write batch before verifying recovery.
        s.start()
        outcome3, kube3 = s.wait_ready(a.ready_timeout)
        result["followup_restart"] = outcome3
        if kube3 is None:
            failures.append(f"torn-tail: server failed second restart after follow-up writes ({outcome3}):\n{s.log_tail()}")
            s.cleanup()
            result["lost_acknowledged_writes"] = total_lost
            result["durability_violations"] = total_dur_viol + 1
        else:
            v2 = _verify_restart(
                "torn-tail followup", kube3, ledger, a.namespace, 2, rv_after_followup, failures, pinned_root=ctx.pinned_run_dir
            )
            v2.pop("live")
            total_lost += v2.pop("lost")
            total_dur_viol += v2.pop("durability_violations")
            result["followup_recovery"] = v2
            rc3 = s.sigterm(a.shutdown_timeout)
            if rc3 != 0:
                failures.append(f"torn-tail: followup SIGTERM exit status {rc3}, expected 0")
            result["followup_sigterm_exit_status"] = rc3
            result["lost_acknowledged_writes"] = total_lost
            result["durability_violations"] = total_dur_viol
            if total_dur_viol == 0 and total_lost == 0:
                result["recovery_verified"] = True
                result["readback_status"] = "verified"
            else:
                result["readback_status"] = "violations"
    result.update(_check_post_exit("torn-tail final", s, failures))
    return {"passed": not failures, "failures": failures, "acked_keys": len(ledger.acked), **result}


def scenario_midfile(ctx: Ctx) -> dict[str, Any]:
    a = ctx.args
    failures: list[str] = []
    s = ctx.server("midfile", ctx.run_dir / "midfile-data")
    ledger = ctx.ledger("midfile")
    s.start()
    kube = s.require_ready(a.ready_timeout)
    ensure_namespace(kube, a.namespace, secret_values=ctx.secret_values)
    write_sequential(kube, ledger, a.namespace, a.sequential_writes, a.seed, 0, {}, secret_values=ctx.secret_values)
    ledger.record_kill_boundary(0, lambda: 0, s.send_sigkill)
    rc_a = s.wait_exit()
    if rc_a != -signal.SIGKILL:
        failures.append(f"midfile batch A: exit status {rc_a}, expected -SIGKILL")
    _check_post_exit("midfile batch A", s, failures)
    s.start()
    kube = s.require_ready(a.ready_timeout)
    v = _verify_restart("midfile pre-injection", kube, ledger, a.namespace, 1, ledger.max_acked_rv, failures, pinned_root=ctx.pinned_run_dir)
    write_sequential(kube, ledger, a.namespace, a.sequential_writes, a.seed, 1, v["live"], secret_values=ctx.secret_values)
    ledger.record_kill_boundary(1, lambda: 0, s.send_sigkill)
    rc_b = s.wait_exit()
    if rc_b != -signal.SIGKILL:
        failures.append(f"midfile batch B: exit status {rc_b}, expected -SIGKILL")
    _check_post_exit("midfile batch B", s, failures)
    inj = inject_midfile_corruption(s.wal_dir, a.midfile_target, pinned_root=s.data_root)
    # P1-8: snapshot complete store/WAL directory inventory + SHA-256 BEFORE restart.
    store_dir = s.data_dir / "store"
    before_inventory = snapshot_store_inventory(store_dir, pinned_root=s.data_root)
    log(f"midfile: flipped byte {inj['segment']}@{inj['byte_offset']} ({inj['target']})")
    s.start()
    outcome, kube2 = s.wait_ready(a.midfile_ready_timeout)
    result: dict[str, Any] = {
        "batch_a_exit_status": rc_a,
        "batch_b_exit_status": rc_b,
        "injection": inj,
        "restart": outcome,
        "wal_files_checked": len(before_inventory),
    }
    violations: list[dict[str, Any]] = []
    if kube2 is not None:
        res = verify_recovered(ledger, make_fetch(kube2), 2, pinned_root=ctx.pinned_run_dir)
        violations = res["violations"]
        result["recovery"] = {k: val for k, val in res.items() if k != "live"}
        # P1-9: strictly require SIGTERM exit code 0 on recovered-intact branch.
        rc2 = s.sigterm(a.shutdown_timeout)
        result["sigterm_exit_status"] = rc2
        if rc2 != 0:
            failures.append(f"midfile: SIGTERM exit status {rc2}, expected 0")
    elif outcome == "refused":
        rc = s.proc.returncode if s.proc else None
        result["exit_status"] = rc
        full_log = s.raw_log()
        result["log_tail"] = s.log_tail()[-600:]
        # P1-8: require WAL-corruption-specific non-signal non-zero refusal.
        refusal_ok, refusal_reason = validate_wal_corruption_refusal(rc, full_log)
        result["refusal_reason"] = refusal_reason
        if not refusal_ok:
            outcome = refusal_reason
        # P1-8: verify COMPLETE pre-restart store/WAL directory inventory & SHA-256 hashes untouched.
        after_inventory = snapshot_store_inventory(store_dir, pinned_root=s.data_root)
        inv_diff = diff_inventories(before_inventory, after_inventory)
        untouched = not any(inv_diff.values())
        result["disk_untouched"] = untouched
        if not untouched:
            result["inventory_diff"] = inv_diff
            failures.append(f"midfile: refused start-up but modified store/WAL files: {inv_diff}")
    else:
        s.cleanup()
    verdict, ok = midfile_verdict(outcome, violations)
    result["verdict"] = verdict
    # P1-2: refusal performs no post-crash read-back -> record distinct status, NEVER recovery_verified=True.
    if verdict == "refused-startup":
        result["recovery_verified"] = False
        result["readback_status"] = "not-applicable-refused"
    elif outcome == "ready" and not violations:
        result["recovery_verified"] = True
        result["readback_status"] = "verified"
    elif outcome == "ready":
        result["recovery_verified"] = False
        result["readback_status"] = "violations"
    else:
        result["recovery_verified"] = False
        result["readback_status"] = "failed"
    result["lost_acknowledged_writes"] = sum(1 for x in violations if x["verdict"] == VERDICT_LOST)
    result["durability_violations"] = len(violations)
    if not ok:
        failures.append(f"midfile: {verdict} ({len(violations)} acknowledged-write violations)")
    result.update(_check_post_exit("midfile final", s, failures))
    return {"passed": not failures, "failures": failures, **result}


SCENARIO_FUNCS: dict[str, Callable[[Ctx], dict[str, Any]]] = {
    "kill": scenario_kill,
    "watch": scenario_watch,
    "torn-tail": scenario_torn_tail,
    "midfile": scenario_midfile,
}


# ---------------------------------------------------------------------------
# CLI & atomic report output (P1-1, P1-2, P1-11, P1-14)
# ---------------------------------------------------------------------------

DESCRIPTION = "Phase-3 test-crash-powerloss: crash-kill and power-loss qualification of rustkube-server-single"


def parse_scenarios(value: str) -> list[str]:
    items = [x.strip() for x in value.split(",") if x.strip()]
    bad = [x for x in items if x not in SCENARIOS]
    if bad or not items:
        raise argparse.ArgumentTypeError(f"unknown scenarios {bad}; choose from {','.join(SCENARIOS)}")
    return [x for x in SCENARIOS if x in items]


def _load_rc_hook() -> Any:
    import importlib.util
    hp = pathlib.Path(__file__).resolve().parents[1] / "release-candidate" / "hook.py"
    spec = importlib.util.spec_from_file_location("rk_rc_hook", hp)
    if spec is None or spec.loader is None:
        raise SafetyError(f"cannot load RC hook at {hp}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=DESCRIPTION)
    p.add_argument("--bin-dir", required=True, type=pathlib.Path, help=f"directory holding the release {SERVER_BIN}")
    p.add_argument("--work-dir", required=True, type=pathlib.Path, help="durable (non-tmpfs) directory for run data")
    p.add_argument("--report-out", type=pathlib.Path, help="write the JSON report here")
    p.add_argument("--rc", type=pathlib.Path, help="Policy-18 RC manifest.json: verify staged binaries and record result")
    p.add_argument("--scenarios", type=parse_scenarios, default=list(SCENARIOS), help=f"comma list of {','.join(SCENARIOS)}")
    p.add_argument("--kill-cycles", type=int, default=10)
    p.add_argument("--writers-per-kind", type=int, default=2)
    p.add_argument("--keys-per-writer", type=int, default=4)
    p.add_argument("--min-acks-per-cycle", type=int, default=20)
    p.add_argument("--dwell-min", type=float, default=0.5, help="seconds of write load after min acks, before SIGKILL")
    p.add_argument("--dwell-max", type=float, default=2.0)
    p.add_argument("--sequential-writes", type=int, default=40)
    p.add_argument("--midfile-target", choices=("older-segment", "active-segment"), default="older-segment")
    p.add_argument("--ready-timeout", type=float, default=120.0)
    p.add_argument("--midfile-ready-timeout", type=float, default=60.0)
    p.add_argument("--cycle-ack-timeout", type=float, default=60.0)
    p.add_argument("--shutdown-timeout", type=float, default=60.0)
    p.add_argument("--namespace", default=DEFAULT_NAMESPACE)
    p.add_argument("--seed", type=int, default=20261205)
    p.add_argument("--server-arg", action="append", default=[], help="extra server flag (repeatable, use --server-arg=--flag)")
    p.add_argument("--keep-run-dir", action="store_true", help="keep the run directory even on success (always kept on failure)")
    p.add_argument(
        "--runtime", choices=RUNTIME_MODES, default=RUNTIME_FAKE,
        help="fake: --fake-runtime (prep only, never counts for the gate); real: the server's real pod runtime "
        "(external rustkube-rt via --server-arg=--runtime-socket=...), with a sentinel pod proving container "
        "re-adoption and netns/IP/mount leak checks after every kill",
    )
    p.add_argument("--sentinel-image", default=DEFAULT_SENTINEL_IMAGE, help="--runtime real: sentinel pod image")
    p.add_argument("--sentinel-ready-timeout", type=float, default=300.0, help="--runtime real: sentinel Ready / teardown timeout")
    p.add_argument("--sentinel-settle", type=float, default=2.0, help="--runtime real: seconds the re-adopted sentinel must stay unchanged+Ready")
    p.add_argument("--sentinel-final-settle", type=float, default=10.0, help="--runtime real: settle after the final restart")
    p.add_argument(
        "--leak-path", type=pathlib.Path, action="append", default=None,
        help=f"--runtime real: host dir whose entries/mounts must not leak (repeatable; default {','.join(DEFAULT_LEAK_PATHS)})",
    )
    p.add_argument("--allow-volatile-wal", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--ephemeral", action="store_true", help=argparse.SUPPRESS)
    return p


def _validate_report_destination(path: pathlib.Path) -> None:
    """Refuse symlink destinations or symlink parent directories for `--report-out` (P1-11)."""
    if path.is_symlink():
        raise SafetyError(f"refusing symlink --report-out destination: {path}")
    if path.exists() and not path.is_file():
        raise SafetyError(f"refusing non-regular --report-out destination: {path}")
    if path.parent.is_symlink():
        raise SafetyError(f"refusing symlink --report-out parent directory: {path.parent}")


def validate_args(a: argparse.Namespace) -> None:
    if a.allow_volatile_wal or a.ephemeral:
        raise SafetyError("refusing --allow-volatile-wal/--ephemeral: power-loss qualification requires a durable WAL")
    for name in ("kill_cycles", "writers_per_kind", "keys_per_writer", "min_acks_per_cycle", "sequential_writes"):
        if getattr(a, name) < 1:
            raise SafetyError(f"--{name.replace('_', '-')} must be >= 1")
    if not 0 <= a.dwell_min <= a.dwell_max:
        raise SafetyError("--dwell-min must be within [0, --dwell-max]")
    if not re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", a.namespace):
        raise SafetyError(f"invalid --namespace {a.namespace!r}")
    if a.report_out is not None:
        _validate_report_destination(a.report_out)
    if a.sentinel_ready_timeout <= 0 or a.sentinel_settle < 0 or a.sentinel_final_settle < 0:
        raise SafetyError("--sentinel-ready-timeout must be > 0 and --sentinel-settle >= 0")
    build_server_argv(pathlib.Path(SERVER_BIN), pathlib.Path("/nonexistent"), 1, list(a.server_arg), a.runtime)


def resolve_binary(bin_dir: pathlib.Path) -> pathlib.Path:
    b = bin_dir / SERVER_BIN
    if not b.is_file() or not os.access(b, os.X_OK):
        raise SafetyError(f"{b} is not an executable file")
    return b.resolve()


def _unlink_if_identity(dir_fd: int, name: str, ident: tuple[int, int]) -> bool:
    """Unlink `name` in `dir_fd` only if it is still the inode `ident` we published; True if removed.

    R4 P1-2: an `unlink` failure (e.g. `EROFS`) propagates; only the best-effort
    directory fsync after a successful unlink is tolerated.
    """
    try:
        st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return False
    if (st.st_dev, st.st_ino) != ident or not stat.S_ISREG(st.st_mode):
        return False
    os.unlink(name, dir_fd=dir_fd)
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    return True


def retract_report(path: pathlib.Path, ident: tuple[int, int]) -> bool:
    """Remove an earlier publication of THIS run (same inode) from `path`; True if it was removed (R3 P1-3/P1-9)."""
    dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        return _unlink_if_identity(dir_fd, path.name, ident)
    finally:
        os.close(dir_fd)


DEFERRED_SIGNALS = (signal.SIGTERM, signal.SIGINT)
PASSING_OUTCOMES = ("PASS", "prep-pass")
ROLLBACK_NOT_NEEDED = "not-needed-non-passing"
ROLLBACK_UNLINKED = "unlinked"
ROLLBACK_NOT_VISIBLE = "not-visible"
ROLLBACK_OVERWRITTEN = "overwritten-fail-stub"
ROLLBACK_FAILED = "failed"


class PublicationCancelled(Exception):
    """A deferred SIGTERM/SIGINT arrived before `os.replace`: the report was NOT published (R4 P1-1)."""


class ReportPublicationError(OSError):
    """Publication failed AFTER `os.replace` (R4 P1-2).

    Carries the exact published `(st_dev, st_ino)` and the rollback outcome; a
    rollback that could neither unlink nor overwrite a passing report is
    `rollback == "failed"` and must be reported loudly, never dropped.
    """

    def __init__(self, msg: str, published: tuple[int, int], rollback: str, rollback_errors: list[str]) -> None:
        super().__init__(errno.EIO, msg)
        self.published = published
        self.rollback = rollback
        self.rollback_errors = list(rollback_errors)

    @property
    def rollback_failed(self) -> bool:
        return self.rollback == ROLLBACK_FAILED


def is_passing_report(report: dict[str, Any]) -> bool:
    return report.get("outcome") in PASSING_OUTCOMES or report.get("passed") is True


def _fail_stub(reason: str) -> bytes:
    stub = {
        "schema": REPORT_SCHEMA,
        "node": NODE_ID,
        "outcome": "FAIL",
        "status": "FAIL",
        "passed": False,
        "counts_for_gate": False,
        "error": reason,
    }
    return (json.dumps(stub, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _rollback_published(dir_fd: int, name: str, fd: int, ident: tuple[int, int]) -> tuple[str, list[str]]:
    """Make a just-renamed, non-durable PASSING report stop being a pass (R4 P1-2).

    1. Overwrite the published inode IN PLACE through its still-open FD with a FAIL
       stub (works even where `unlink` does not, e.g. a non-writable directory).
    2. `unlink` it if the name still refers to that inode.
    Every failure is recorded; `"failed"` means a passing report may remain visible.
    """
    errors: list[str] = []
    overwritten = False
    try:
        stub = _fail_stub("report publication failed: directory fsync failed after rename; passing report retracted")
        os.ftruncate(fd, 0)
        if os.pwrite(fd, stub, 0) != len(stub):
            raise OSError(errno.EIO, "short write overwriting published report")
        os.fsync(fd)
        overwritten = True
    except OSError as e:
        errors.append(f"overwrite-in-place: {type(e).__name__} (errno={e.errno})")
    try:
        if _unlink_if_identity(dir_fd, name, ident):
            return ROLLBACK_UNLINKED, errors
        return ROLLBACK_NOT_VISIBLE, errors
    except OSError as e:
        errors.append(f"unlink: {type(e).__name__} (errno={e.errno})")
    if overwritten:
        return ROLLBACK_OVERWRITTEN, errors
    return ROLLBACK_FAILED, errors


def write_report(
    path: pathlib.Path,
    report: dict[str, Any],
    before_replace: Callable[[], bool] | None = None,
) -> tuple[int, int]:
    """Atomically write JSON report via exclusive `0600` temp file (`O_CREAT|O_EXCL|O_NOFOLLOW`), refusing symlinks (P1-11).

    Returns the published `(st_dev, st_ino)`. The temp file is written and fsync'd
    BEFORE `os.replace`. R4 P1-1: with `before_replace`, SIGTERM/SIGINT are blocked
    across [pre-replace check, `os.replace`, directory fsync]; if the check reports
    a pending signal, nothing is published (`PublicationCancelled`). R4 P1-2: if
    anything fails after `os.replace` for a PASSING report, it is overwritten in
    place with a FAIL stub and unlinked; the result (including an unrecoverable
    `EROFS` rollback failure) is raised as `ReportPublicationError`, never dropped.
    """
    _validate_report_destination(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            raise SafetyError(f"refusing symlink/non-dir --report-out parent: {path.parent}") from e
        raise
    tmp_name: str | None = None
    fd: int | None = None
    try:
        def _check_dst_in_dir() -> None:
            try:
                dst_st = os.lstat(path.name, dir_fd=dir_fd)
            except FileNotFoundError:
                return
            if stat.S_ISLNK(dst_st.st_mode) or not stat.S_ISREG(dst_st.st_mode):
                raise SafetyError(f"refusing symlink or non-regular --report-out destination: {path}")

        _check_dst_in_dir()
        data = (json.dumps(report, indent=2, sort_keys=True, default=str) + "\n").encode("utf-8")
        passing = is_passing_report(report)
        for _ in range(8):
            cand = f".{path.name}.{os.getpid()}.{secrets.token_hex(12)}.tmp"
            try:
                fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if fd is None or tmp_name is None:
            raise OSError("failed to allocate exclusive temp report file")
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write writing report")
            written += n
        os.fsync(fd)
        tmp_st = os.fstat(fd)
        published = (tmp_st.st_dev, tmp_st.st_ino)
        _check_dst_in_dir()
        block = before_replace is not None and threading.current_thread() is threading.main_thread()
        # Blocking also runs any already-caught Python signal handler (CPython checks
        # signals right after pthread_sigmask), so the check below sees it.
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, DEFERRED_SIGNALS) if block else None
        try:
            if before_replace is not None and before_replace():
                raise PublicationCancelled("SIGTERM/SIGINT arrived before os.replace: report not published")
            os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            tmp_name = None
            try:
                os.fsync(dir_fd)
            except OSError as e:
                if not passing:
                    raise ReportPublicationError(
                        f"directory fsync failed after publishing a non-passing report: {e}", published, ROLLBACK_NOT_NEEDED, []
                    ) from e
                rollback, errs = _rollback_published(dir_fd, path.name, fd, published)
                raise ReportPublicationError(
                    f"directory fsync failed after rename: {e}; rollback={rollback}", published, rollback, errs
                ) from e
            except BaseException:
                if passing:
                    _rollback_published(dir_fd, path.name, fd, published)
                raise
        finally:
            if old_mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
        return published
    finally:
        if fd is not None:
            os.close(fd)
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def runtime_criteria_coverage(report: dict[str, Any]) -> tuple[str, list[str]]:
    """`(runtime, uncovered runtime criteria)` from EVIDENCE, never from flags alone.

    A criterion is covered only by a `--runtime real` kill scenario (no `--fake-runtime`
    in the server argv) whose sentinel checks ran after EVERY kill cycle and passed:
    re-adoption on all `kill_cycles` restarts; zero leaks on all of them plus a leak-free
    post-delete teardown. Anything less leaves the criterion in `not_covered_here`.
    """
    argv_tpl = report.get("server_argv_template") or []
    kill_sc = (report.get("scenarios") or {}).get("kill") or {}
    rc = kill_sc.get("runtime_checks") or {}
    if not argv_tpl or "--fake-runtime" in argv_tpl or rc.get("runtime") != RUNTIME_REAL:
        return RUNTIME_FAKE, list(RUNTIME_CRITERIA)
    n = int(kill_sc.get("kill_cycles", 0))
    not_covered: list[str] = []
    if not (
        n > 0
        and int(rc.get("leak_checks", 0)) >= n
        and rc.get("leaks") == []
        and rc.get("teardown_leak_free") is True
        and rc.get("leak_checks_verified") is True
    ):
        not_covered.append(CRITERION_NO_LEAKS)
    if not (n > 0 and int(rc.get("readoption_checks", 0)) >= n and rc.get("readoption_verified") is True):
        not_covered.append(CRITERION_READOPTED)
    return RUNTIME_REAL, not_covered


def exit_criteria(report: dict[str, Any]) -> dict[str, Any]:
    """Compute qualification exit criteria strictly (P1-1, P1-2)."""
    sc = report["scenarios"]
    kill_sc = sc.get("kill") or {}
    kills_under_load = int(kill_sc.get("kills_under_write_load", 0))
    idle_kills = int(kill_sc.get("idle_kills", 0))
    injected = kills_under_load + sum(1 for k in ("torn-tail", "midfile") if k in sc)
    durable = [k for k in sc if k != "watch"]
    lost = sum(int(sc[k].get("lost_acknowledged_writes", 0)) for k in durable)
    durability_violations = sum(int(sc[k].get("durability_violations", 0)) for k in durable)
    refused_scenarios = [k for k in durable if sc[k].get("readback_status") == "not-applicable-refused"]
    readback_scenarios = [k for k in durable if sc[k].get("readback_status") != "not-applicable-refused"]

    if not durable:
        no_ack_lost = False
        no_ack_lost_status = "not-verified"
    elif not readback_scenarios and refused_scenarios:
        # P1-2: refusal performed no post-crash read-back; never claim no_acknowledged_write_lost=True.
        no_ack_lost = False
        no_ack_lost_status = "not-applicable-refused"
    else:
        readback_ok = all(
            sc[k].get("recovery_verified") is True and int(sc[k].get("durability_violations", 0)) == 0
            for k in readback_scenarios
        )
        refused_ok = all(sc[k].get("passed") is True for k in refused_scenarios)
        no_ack_lost = (
            bool(readback_scenarios)
            and readback_ok
            and refused_ok
            and lost == 0
            and durability_violations == 0
            and not report.get("error")
        )
        no_ack_lost_status = "verified" if no_ack_lost else "failed"

    runtime, not_covered = runtime_criteria_coverage(report)
    target_met = (
        injected >= TARGET_INJECTED_CRASHES
        and int(kill_sc.get("kill_cycles", 0)) >= TARGET_INJECTED_CRASHES
        and kills_under_load >= TARGET_INJECTED_CRASHES
    )
    return {
        "lost_acknowledged_writes": lost,
        "durability_violations": durability_violations,
        "no_acknowledged_write_lost": no_ack_lost,
        "no_acknowledged_write_lost_status": no_ack_lost_status,
        "refused_without_readback": refused_scenarios,
        "injected_crashes": injected,
        "kills_under_write_load": kills_under_load,
        "idle_kills": idle_kills,
        "target_injected_crashes": TARGET_INJECTED_CRASHES,
        "target_met": target_met,
        "runtime": runtime,
        "containers_readopted": CRITERION_READOPTED not in not_covered,
        "no_leaked_netns_ip_mount": CRITERION_NO_LEAKS not in not_covered,
        "not_covered_here": not_covered,
    }


def compute_run_outcome(report: dict[str, Any], code: int) -> tuple[str, bool, list[str]]:
    """Reserve `PASS` + `counts_for_gate=True` strictly for runs satisfying ALL gate criteria (P1-1)."""
    if code == EXIT_REFUSED:
        return "REFUSED", False, ["refused"]
    if code != EXIT_PASS or not report.get("passed") or report.get("error"):
        return "FAIL", False, ["failed"]
    sc = report.get("scenarios") or {}
    ec = report.get("exit_criteria") or {}
    gaps: list[str] = []
    if set(sc) != set(SCENARIOS):
        gaps.append("incomplete-scenarios")
    if not ec.get("target_met"):
        gaps.append("kill-cycles-below-target")
    if ec.get("no_acknowledged_write_lost") is not True:
        gaps.append("durability-readback-unverified")
    if "--fake-runtime" in (report.get("server_argv_template") or []) or ec.get("runtime") != RUNTIME_REAL:
        gaps.append("fake-runtime-uncovered-criteria")
    elif ec.get("not_covered_here"):
        gaps.append("runtime-criteria-unverified")
    if gaps:
        return "prep-pass", False, gaps
    return "PASS", True, []


def _finalize_verdict(report: dict[str, Any], code: int) -> int:
    """Synchronize all top-level and exit_criteria verdict fields from one authoritative final outcome."""
    if code != EXIT_PASS:
        report["passed"] = False
    ec = exit_criteria(report)
    report["exit_criteria"] = ec
    outcome, counts_for_gate, gate_gaps = compute_run_outcome(report, code)
    report["outcome"] = outcome
    report["status"] = outcome
    report["counts_for_gate"] = counts_for_gate
    report["gate_gaps"] = gate_gaps
    ec["outcome"] = outcome
    ec["status"] = outcome
    ec["counts_for_gate"] = counts_for_gate
    ec["gate_gaps"] = list(gate_gaps)
    ec["passed"] = bool(report["passed"])
    return code


def _drain_pending_signals() -> list[int]:
    """Consume (without running handlers) every SIGTERM/SIGINT pending on this blocked thread."""
    out: list[int] = []
    while True:
        try:
            info = signal.sigtimedwait(DEFERRED_SIGNALS, 0)
        except (OSError, ValueError):
            return out
        if info is None:
            return out
        out.append(int(info.si_signo))


def run(
    argv: list[str] | None = None,
    fs_type_of: Callable[[pathlib.Path], str] = filesystem_type,
    restore_signal_handlers: bool = True,
) -> tuple[int, dict[str, Any]]:
    """Run the qualification; returns `(exit_code, report)`.

    R4 P1-1: SIGTERM/SIGINT deferral stays active across verdict finalization, the
    pre-replace check, `os.replace` + directory fsync, and the exit decision. A
    signal that arrives before `os.replace` means `prep-pass`/`PASS` is never
    published: the interrupted FAIL report is published instead. Handlers are
    restored (with both signals blocked, so nothing can slip in between the last
    check and the restore) only once the final verdict is durably on disk; a signal
    arriving after that point is absorbed. `restore_signal_handlers=False` (used by
    `main`) keeps absorbing until the process exits with the committed code.
    """
    args = build_parser().parse_args(argv)
    secret_values = extract_sensitive_values(list(args.server_arg))
    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "node": NODE_ID,
        "started_unix": int(time.time()),
        "scenarios": {},
        "passed": False,
        "outcome": "FAIL",
        "status": "FAIL",
        "counts_for_gate": False,
        "gate_gaps": [],
    }
    servers: list[ServerProcess] = []
    run_dir: pathlib.Path | None = None
    pinned_run_dir: PinnedDir | None = None
    ctx: Ctx | None = None
    code = EXIT_FAIL

    # P1-13 & R2-2: route SIGTERM/SIGINT cleanly through teardown and keep signals
    # deferred until ALL owned processes have been killed and reaped.
    in_main = threading.current_thread() is threading.main_thread()
    in_teardown = False
    deferred_signals: list[int] = []
    seen_signals = 0
    published_ident: tuple[int, int] | None = None
    # Whether the report this run last published at --report-out is a passing one.
    published_passing = False
    prev_sigterm: Any = None
    prev_sigint: Any = None
    if in_main:
        def _on_signal(signum: int, _frame: Any) -> None:
            nonlocal in_teardown
            if in_teardown:
                deferred_signals.append(signum)
                return
            in_teardown = True
            raise SignalInterrupt(f"signal {signum}")

        prev_sigterm = signal.getsignal(signal.SIGTERM)
        prev_sigint = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)

    def _apply_signals(cur_code: int) -> int:
        """Fold every deferred SIGTERM/SIGINT into the verdict (interrupted runs never pass)."""
        sigs = list(deferred_signals)
        report.setdefault("cleanup", {})["deferred_signals"] = sigs
        report["interrupted"] = {"signal": sigs[0], "signals": sigs}
        if not report.get("error"):
            report["error"] = f"SignalInterrupt: signal {sigs[0]}"
        return _finalize_verdict(report, EXIT_FAIL if cur_code == EXIT_PASS else cur_code)

    def _signal_pending() -> bool:
        return len(deferred_signals) > seen_signals

    def _loud(msg: str) -> None:
        log(f"!!! {msg}")
        report.setdefault("cleanup", {}).setdefault("publication_alerts", []).append(msg)

    def _publish(cur_code: int) -> int:
        """Publish the report; on failure retract any earlier PASSING publication of this run (R3 P1-9, R4 P1-2).

        Raises `PublicationCancelled` (nothing published) when a deferred signal
        arrived before `os.replace`.
        """
        nonlocal published_ident, published_passing
        if args.report_out is None:
            return cur_code
        cleanup = report.setdefault("cleanup", {})
        try:
            ident = write_report(args.report_out, report, before_replace=_signal_pending if in_main else None)
            published_ident, published_passing = ident, is_passing_report(report)
            return cur_code
        except PublicationCancelled:
            raise
        except SafetyError as e:
            report["error"] = redact_text(f"refused: {e}", secret_values)[:500]
            report["error_detail"] = structured_error_detail(e, secret_values)
            new_code, republish = _finalize_verdict(report, EXIT_REFUSED), False
        except OSError as e:
            report["error"] = redact_text(
                f"report publication failed: {type(e).__name__}: {e}", secret_values
            )[:500]
            report["error_detail"] = structured_error_detail(e, secret_values)
            cleanup["report_publication_failed"] = True
            if isinstance(e, ReportPublicationError):
                cleanup["publication_error"] = {
                    "published_ident": list(e.published),
                    "rollback": e.rollback,
                    "rollback_errors": e.rollback_errors,
                }
                if e.rollback_failed:
                    # The passing inode is still visible at --report-out: never silent.
                    published_ident, published_passing = e.published, True
                    cleanup["report_retraction_failed"] = True
                    cleanup["publication_rollback_failed"] = True
                    _loud(
                        f"publication_rollback_failed: non-durable passing report {args.report_out} could be neither "
                        f"overwritten nor unlinked ({'; '.join(e.rollback_errors)}); run FAILED"
                    )
                elif e.rollback == ROLLBACK_NOT_NEEDED:
                    # A non-passing report was renamed into place (not durably).
                    published_ident, published_passing = e.published, False
                else:
                    # The rename superseded any earlier publication and the rollback made it non-passing.
                    published_ident, published_passing = None, False
            new_code, republish = _finalize_verdict(report, EXIT_FAIL), True
        if published_ident is not None and published_passing:
            # A superseded passing (prep-pass/PASS) publication must never outlive a non-zero exit.
            try:
                if retract_report(args.report_out, published_ident):
                    published_ident, published_passing = None, False
            except OSError as e:
                cleanup["report_retraction_failed"] = True
                cleanup["retraction_error"] = f"{type(e).__name__} (errno={e.errno})"
                _loud(f"report_retraction_failed: could not unlink superseded passing report {args.report_out}: {e}")
        if republish:
            try:
                published_ident = write_report(args.report_out, report)
                published_passing = is_passing_report(report)
            except ReportPublicationError as e:
                # The FAIL report was renamed into place (not durably): it still supersedes any pass.
                cleanup["republish_error"] = f"{type(e).__name__}: {e}"[:300]
                published_ident, published_passing = e.published, is_passing_report(report)
            except (SafetyError, OSError) as e:
                cleanup["republish_error"] = f"{type(e).__name__}: {e}"[:300]
        if args.report_out is not None and published_ident is not None and published_passing and new_code != EXIT_PASS:
            cleanup["passing_report_may_remain"] = True
            if not str(report.get("error", "")).endswith("PASSING REPORT NOT RETRACTED"):
                report["error"] = f"{report.get('error', '')}; PASSING REPORT NOT RETRACTED"[-500:]
            _loud(f"a passing report of this run may remain at {args.report_out} although the run FAILED")
        return new_code

    def _commit_final(cur_code: int) -> int:
        """Publish the final verdict ONCE; any deferred signal (before or during publication) forces FAIL.

        R3 P1-3 / R4 P1-1: a signal seen before `os.replace` cancels publication of the
        pending verdict (nothing published) and the interrupted FAIL report is
        published instead; one seen after `os.replace` supersedes it with FAIL.
        """
        nonlocal seen_signals
        rounds = 0
        while True:
            if len(deferred_signals) > seen_signals:
                seen_signals = len(deferred_signals)
                cur_code = _apply_signals(cur_code)
            try:
                cur_code = _publish(cur_code)
            except PublicationCancelled:
                rounds += 1
                if rounds < 8:
                    continue
                report.setdefault("cleanup", {})["publication_cancelled_repeatedly"] = True
                return _apply_signals(cur_code)
            rounds += 1
            if len(deferred_signals) == seen_signals or rounds >= 8:
                return cur_code

    def _release_signals(cur_code: int) -> int:
        """Restore (or keep absorbing) signal handlers only once the final verdict is durably committed (R4 P1-1)."""
        rounds = 0
        while True:
            # Block first: CPython runs every already-caught handler right after
            # pthread_sigmask, and anything later stays pending (not lost, not lethal).
            old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, DEFERRED_SIGNALS)
            deferred_signals.extend(_drain_pending_signals())
            if len(deferred_signals) > seen_signals and rounds < 8:
                signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
                rounds += 1
                cur_code = _commit_final(cur_code)
                continue
            try:
                if restore_signal_handlers:
                    signal.signal(signal.SIGTERM, prev_sigterm)
                    signal.signal(signal.SIGINT, prev_sigint)
                absorbed = _drain_pending_signals()
                if absorbed:
                    report.setdefault("cleanup", {})["post_commit_signals_absorbed"] = absorbed
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
            return cur_code

    try:
        validate_args(args)
        if args.report_out is not None:
            # R4 P1-2: a provisional non-passing report replaces any stale report at
            # --report-out BEFORE anything starts: a crash mid-run never leaves a pass.
            provisional = {**report, "outcome": "IN_PROGRESS", "status": "IN_PROGRESS", "provisional": True}
            try:
                published_ident = write_report(args.report_out, provisional)
            except SafetyError:
                raise
            except OSError as e:
                raise VerificationError(f"provisional report publication failed: {type(e).__name__}: {e}") from e
        binary = resolve_binary(args.bin_dir)
        if args.rc is not None:
            req_bins = [SERVER_BIN]
            if args.runtime == RUNTIME_REAL:
                for extra_bin in ("rustkube-rt", "rustkube-launch", "rustkube-anchor"):
                    if (args.bin_dir / extra_bin).exists():
                        req_bins.append(extra_bin)
            try:
                rc_info = _load_rc_hook().verify_rc(args.rc, args.bin_dir, req_bins)
            except Exception as e:
                raise SafetyError(f"RC manifest verification failed: {e}") from e
            report["rc"] = {
                k: rc_info[k]
                for k in ("rc_id", "commit", "branch", "profile", "manifest_sha256", "verified_binaries")
            }
        if args.work_dir.is_symlink():
            raise SafetyError(f"refusing symlink --work-dir: {args.work_dir}")
        work_dir = args.work_dir.resolve()
        if not work_dir.is_dir():
            raise SafetyError(f"--work-dir {work_dir} is not a directory")
        report["work_dir_fstype"] = refuse_volatile(work_dir, fs_type_of)
        report["binary"] = {"path": str(binary), "sha256": file_sha256(binary)}
        report["config"] = {
            k: (redact_argv(list(getattr(args, k))) if k == "server_arg" else getattr(args, k))
            for k in ("scenarios", "kill_cycles", "writers_per_kind", "keys_per_writer", "min_acks_per_cycle", "sequential_writes", "midfile_target", "seed", "server_arg", "runtime")
        }
        pinned_run_dir = create_pinned_run_dir(work_dir, prefix=RUN_DIR_PREFIX)
        run_dir = pinned_run_dir.path
        ctx = Ctx(args, binary, run_dir, pinned_run_dir, servers, report, secret_values=secret_values)
        report["server_argv_template"] = redact_argv(
            build_server_argv(binary, pathlib.Path("<data-dir>"), 0, list(args.server_arg), args.runtime)
        )
        for name in args.scenarios:
            log(f"scenario {name}: start")
            ctx.partial = {}
            try:
                res = SCENARIO_FUNCS[name](ctx)
            except (DurabilityViolation, RuntimeViolation) as e:
                # Fail fast: record the aborted scenario with its FIRST violation, then stop the run.
                report["scenarios"][name] = {**ctx.partial, **e.partial_result()}
                report["first_violation"] = e.violation
                log(f"scenario {name}: FAIL (aborted on first gate violation)")
                raise
            report["scenarios"][name] = res
            log(f"scenario {name}: {'PASS' if res['passed'] else 'FAIL'}")
        report["passed"] = all(r["passed"] for r in report["scenarios"].values())
        code = EXIT_PASS if report["passed"] else EXIT_FAIL
        in_teardown = True
    except SafetyError as e:
        in_teardown = True
        report["error"] = redact_text(f"refused: {e}", secret_values)[:500]
        report["error_detail"] = structured_error_detail(e, secret_values)
        code = EXIT_REFUSED
    except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001 - every failure is reported cleanly
        in_teardown = True
        report["error"] = redact_text(f"{type(e).__name__}: {e}", secret_values)[:500]
        report["error_detail"] = structured_error_detail(e, secret_values)
        code = EXIT_FAIL
    finally:
        in_teardown = True
        try:
            report["server_identity"] = next((s.identity for s in servers if s.identity), None)
            surviving_owned: list[int] = []
            for s in servers:
                surviving_owned.extend(s.cleanup())
            for s in servers:
                s.release_data_pin()
            surviving_owned = sorted(set(surviving_owned))
            if surviving_owned:
                report.setdefault("cleanup", {})["surviving_owned_pids"] = surviving_owned
                msg = f"owned child processes survived teardown: {surviving_owned}"
                report.setdefault("cleanup", {})["teardown_error"] = msg
                if not report.get("error"):
                    report["error"] = msg
                code = EXIT_FAIL
            for led in ctx.ledgers if ctx is not None else ():
                led.close()
            if run_dir is not None and pinned_run_dir is not None:
                # P1-13: open-FD observers are diagnostic-only — NEVER SIGKILL unrelated observers!
                observers = sorted(set(processes_holding(run_dir)) - set(surviving_owned))
                if observers:
                    report.setdefault("cleanup", {})["observer_pids"] = observers
                # Never delete the acked-write ledger / run dir of a failed, refused or
                # interrupted run: post-mortem must be able to re-verify every acked write.
                failed_run = code != EXIT_PASS or bool(report.get("error")) or bool(deferred_signals)
                if args.keep_run_dir or failed_run:
                    pinned_run_dir.close()
                    report["run_dir"] = str(run_dir)
                    report["ledgers"] = [str(led.path) for led in (ctx.ledgers if ctx is not None else ()) if led.path is not None]
                    if failed_run:
                        report["run_dir_preserved"] = "failure"
                        log(f"run FAILED: preserved run dir {run_dir} for post-mortem")
                        for lp in report["ledgers"]:
                            log(f"run FAILED: preserved acked-write ledger {lp}")
                else:
                    try:
                        remove_pinned_tree(pinned_run_dir)
                    except Exception as e:  # noqa: BLE001 - teardown failure MUST fail the run, never ignore_errors
                        pinned_run_dir.close()
                        tmsg = redact_text(f"teardown failed: {type(e).__name__}: {e}", secret_values)[:500]
                        report.setdefault("cleanup", {})["teardown_error"] = tmsg
                        if not report.get("error"):
                            report["error"] = tmsg
                        code = EXIT_FAIL
            report["finished_unix"] = int(time.time())
            seen_signals = len(deferred_signals)
            code = _apply_signals(code) if seen_signals else _finalize_verdict(report, code)
            code = _commit_final(code)
            if args.rc is not None and report.get("rc"):
                outcome = report.get("outcome")
                rc_verdict = (
                    "PASS" if outcome == "PASS"
                    else "INCOMPLETE" if outcome == "prep-pass"
                    else "FAIL"
                )
                try:
                    _load_rc_hook().record_rc(
                        args.rc,
                        NODE_ID,
                        rc_verdict,
                        str(args.report_out or "stdout"),
                        counts_for_gate=bool(report.get("counts_for_gate")),
                        verified_binaries=report["rc"].get("verified_binaries"),
                    )
                except Exception as e:  # noqa: BLE001
                    report["rc_record_error"] = redact_text(f"{type(e).__name__}: {e}", secret_values)[:300]
                    if not report.get("error"):
                        report["error"] = f"RC result recording failed: {report['rc_record_error']}"
                    code = _finalize_verdict(report, EXIT_FAIL)
                    code = _commit_final(code)
        finally:
            if in_main:
                code = _release_signals(code)
    return code, report


def main(argv: list[str] | None = None) -> int:
    # R4 P1-1: the CLI keeps absorbing SIGTERM/SIGINT after the verdict is committed,
    # so the process exit status always matches the report on disk.
    code, report = run(argv, restore_signal_handlers=False)
    summary = {
        k: report.get(k)
        for k in ("node", "passed", "outcome", "status", "counts_for_gate", "gate_gaps", "error", "exit_criteria", "first_violation", "run_dir", "ledgers")
    }
    summary["scenarios"] = {k: v.get("passed") for k, v in report["scenarios"].items()}
    print(json.dumps(summary, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
