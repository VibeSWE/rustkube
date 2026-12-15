#!/usr/bin/env python3
"""Orchestrator for build-graph node ``test-client-libs-polyglot``.

Runs the same smoke suite through the four official kubernetes-client
libraries (python, javascript, java, csharp; pins in ``versions.json``)
against either

* the shipped ``rustkube-server-single`` booted from ``--bin-dir``
  (optionally ``--fake-runtime``), or
* an existing cluster reached through ``--kubeconfig``.

Before any driver runs the target's ``/version`` must identify as RustKube
(``compiler == "rustc"`` and ``gitCommit == "rustkube"``); ``--allow-control``
lifts that so the identical suites can be run against the K3s control first,
but a control run never counts for the gate.

The orchestrator mints a short-lived ServiceAccount token with no RBAC grants
(``serviceaccounts/<sa>/token``) and hands each driver a restricted kubeconfig
for the 403 negative check. Each driver writes a JSON result
(``rk-client-libs-polyglot-result/v1``) with exactly :data:`REQUIRED_STEPS`;
the orchestrator validates names, statuses, pinned client versions and the
per-step evidence in :data:`EVIDENCE_RULES`, records every unsupported or
skipped step and every missing toolchain in ``pending_ledger``, deletes only the
namespaces this run provably created (its own ``201 Created`` UID, or an uncertain
creation proven by a per-run secret nonce label that the orchestrator and every
language driver put on the namespaces they create; never a ``200``/``409`` answer to a
create, nor a pre-existing namespace), and atomically publishes a redacted, validated
JSON report (``--report-out``).

The private run directory and its secrets directory are pinned by open
``O_DIRECTORY|O_NOFOLLOW`` fds (paths go through ``/proc/self/fd``), and credentials
are removed through those fds -- and the removal proven -- BEFORE the report is
finalized; a ``PASS`` requires that proof. In boot mode the server's ``--data-dir`` (admin
kubeconfig, cluster CA key) lives inside that secrets directory, so it is covered by the same proof.
Cluster cleanup handles every resource independently: one failure is recorded and never skips the rest. Driver subprocesses get TMPDIR/TMP/TEMP
inside the secrets directory and are torn down as whole process groups whose leader
stays unreaped (so its PGID cannot be recycled) until the group is confirmed empty.
A SIGTERM/SIGINT arriving at any point up to the report commit (``os.replace`` +
directory ``fsync``, run with the signals blocked) yields a non-PASS report and exit
``128 + signum``; a failed commit never leaves a ``PASS`` on disk.

Verdicts: ``PASS`` (every requested language ran and passed every step),
``FAIL`` (anything failed, including preflight or cleanup), ``INCOMPLETE``
(nothing failed but a language was skipped or a step is pending/skipped) and
``REFUSED`` (target identity or arguments rejected). ``counts_for_gate`` is
true only for a ``PASS`` of all four languages, against RustKube booted from
``--bin-dir``, with pod logs/exec exercised, no driver overrides and no
debug-profile binary.

Exit codes: 0 PASS (4 with ``--require-gate`` when it does not count),
1 FAIL, 2 REFUSED/usage, 3 INCOMPLETE.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as _dt
import hashlib
import http.client
import json
import os
import re
import secrets
import shlex
import shutil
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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlsplit

HERE = Path(__file__).resolve().parent
NODE_ID = "test-client-libs-polyglot"
REPORT_SCHEMA = "rk-client-libs-polyglot-report/v1"
RESULT_SCHEMA = "rk-client-libs-polyglot-result/v1"
LANGS: tuple[str, ...] = ("python", "js", "java", "csharp")
LANG_ALIASES = {"py": "python", "javascript": "js", "node": "js", "ts": "js", "typescript": "js",
                "c#": "csharp", "cs": "csharp", "dotnet": "csharp", ".net": "csharp"}
REQUIRED_STEPS: tuple[str, ...] = (
    "version", "discovery", "openapi_v3", "namespace_create", "configmap_crud", "not_found_status",
    "list_pagination", "watch_resume", "patch_merge", "patch_strategic", "patch_apply",
    "rbac_forbidden", "pod_logs", "pod_exec", "namespace_delete",
)
POD_IO_STEPS: tuple[str, ...] = ("pod_logs", "pod_exec")
STEP_STATUSES = ("pass", "fail", "pending", "skipped")
RUN_LABEL = "polyglot.rustkube.dev/run-id"
NONCE_LABEL = "polyglot.rustkube.dev/run-nonce"
NS_PREFIX = "rkpg-"
RBAC_SA = "rkpg-noperm"
DEFAULT_POD_IMAGE = "docker.io/library/busybox:1.36.1"
RUSTKUBE_IDENTITY = {"compiler": "rustc", "gitCommit": "rustkube"}
EXIT = {"PASS": 0, "FAIL": 1, "REFUSED": 2, "INCOMPLETE": 3}
EXIT_NOT_GATE = 4


class HarnessError(Exception):
    """A setup problem the report records as a failure reason."""


class _SignalInterrupt(BaseException):
    """Raised by the orchestrator's SIGTERM/SIGINT handler to trigger ordered teardown."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"interrupted by signal {signum}")
        self.signum = signum


def utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Kubeconfig loading (JSON, PyYAML when present, else a block-YAML subset)
# ---------------------------------------------------------------------------

class KubeconfigError(HarnessError):
    pass


def _yaml_scalar(text: str) -> Any:
    s = text.strip()
    if not s:
        return None
    if s[0] == '"':
        end = _closing_double_quote(s)
        return json.loads(s[: end + 1])
    if s[0] == "'":
        m = re.match(r"'((?:[^']|'')*)'", s)
        if not m:
            raise KubeconfigError(f"unterminated single-quoted scalar: {s[:40]!r}")
        return m.group(1).replace("''", "'")
    s = re.sub(r"\s+#.*$", "", s)
    if s in ("{}",):
        return {}
    if s in ("[]",):
        return []
    if s[0] in "{[&*!|>":
        raise KubeconfigError(f"unsupported YAML construct in kubeconfig: {s[:40]!r} (install PyYAML)")
    if s in ("null", "~", "Null", "NULL"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    return s


def _closing_double_quote(s: str) -> int:
    i = 1
    while i < len(s):
        if s[i] == "\\":
            i += 2
            continue
        if s[i] == '"':
            return i
        i += 1
    raise KubeconfigError(f"unterminated double-quoted scalar: {s[:40]!r}")


def _split_key(content: str) -> tuple[str, str] | None:
    if content[0] in "\"'":
        q = content[0]
        end = _closing_double_quote(content) if q == '"' else content.index("'", 1)
        key = _yaml_scalar(content[: end + 1])
        rest = content[end + 1:]
        if not rest.startswith(":"):
            return None
        return str(key), rest[1:]
    m = re.match(r"([^:#]+?):(\s|$)(.*)$", content)
    if not m:
        return None
    return m.group(1).strip(), m.group(3)


def parse_block_yaml(text: str) -> Any:
    """Parses the block-style YAML subset kubeconfigs use (mappings, ``- `` sequences,
    plain/quoted scalars, ``{}``/``[]``). Anything else raises :class:`KubeconfigError`."""
    lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#") or raw.strip() in ("---", "..."):
            continue
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise KubeconfigError("tab indentation is not valid YAML")
        lines.append((len(raw) - len(raw.lstrip(" ")), raw.strip()))
    if not lines:
        return None
    value, i = _parse_node(lines, 0, lines[0][0])
    if i != len(lines):
        raise KubeconfigError(f"unexpected YAML structure near line {i + 1}: {lines[i][1][:40]!r}")
    return value


def _parse_node(lines: list[tuple[int, str]], i: int, indent: int) -> tuple[Any, int]:
    if lines[i][1] == "-" or lines[i][1].startswith("- "):
        return _parse_seq(lines, i, indent)
    return _parse_map(lines, i, indent)


def _parse_seq(lines: list[tuple[int, str]], i: int, indent: int) -> tuple[list, int]:
    out: list[Any] = []
    while i < len(lines) and lines[i][0] == indent and (lines[i][1] == "-" or lines[i][1].startswith("- ")):
        rest = lines[i][1][1:].lstrip()
        if not rest:
            i += 1
            if i < len(lines) and lines[i][0] > indent:
                val, i = _parse_node(lines, i, lines[i][0])
            else:
                val = None
            out.append(val)
            continue
        child_indent = indent + (len(lines[i][1]) - len(rest))
        if _split_key(rest) is not None:
            lines = lines[:i] + [(child_indent, rest)] + lines[i + 1:]
            val, i = _parse_map(lines, i, child_indent)
        else:
            val, i = _yaml_scalar(rest), i + 1
        out.append(val)
    return out, i


def _parse_map(lines: list[tuple[int, str]], i: int, indent: int) -> tuple[dict, int]:
    out: dict[str, Any] = {}
    while i < len(lines) and lines[i][0] == indent and not (lines[i][1] == "-" or lines[i][1].startswith("- ")):
        kv = _split_key(lines[i][1])
        if kv is None:
            raise KubeconfigError(f"expected 'key: value' at YAML line {i + 1}: {lines[i][1][:40]!r}")
        key, rest = kv
        i += 1
        if rest.strip() and not rest.strip().startswith("#"):
            out[key] = _yaml_scalar(rest)
        elif i < len(lines) and (lines[i][0] > indent or (lines[i][0] == indent and (lines[i][1] == "-" or lines[i][1].startswith("- ")))):
            out[key], i = _parse_node(lines, i, lines[i][0])
        else:
            out[key] = None
    if i < len(lines) and lines[i][0] > indent:
        raise KubeconfigError(f"bad indentation at YAML line {i + 1}")
    return out, i


def load_kubeconfig(path: Path) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    try:
        cfg = json.loads(text)
    except ValueError:
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError:
            cfg = parse_block_yaml(text)
        else:
            cfg = yaml.safe_load(text)
    if not isinstance(cfg, dict):
        raise KubeconfigError(f"{path}: not a kubeconfig mapping")
    return cfg


@dataclass
class ClusterAuth:
    server: str
    ca_pem: str | None = None
    insecure: bool = False
    tls_server_name: str | None = None
    cert_pem: bytes | None = None
    key_pem: bytes | None = None
    token: str | None = None
    context: str = ""


def _named(items: Any, name: str, what: str) -> dict:
    for it in items or []:
        if isinstance(it, dict) and it.get("name") == name:
            return it.get(what) or {}
    raise KubeconfigError(f"kubeconfig has no {what} named {name!r}")


def resolve_auth(cfg: dict, base_dir: Path, context: str | None = None) -> ClusterAuth:
    ctx_name = context or cfg.get("current-context")
    if not ctx_name:
        raise KubeconfigError("kubeconfig has no current-context (pass --context)")
    ctx = _named(cfg.get("contexts"), ctx_name, "context")
    cluster = _named(cfg.get("clusters"), ctx.get("cluster"), "cluster")
    user = _named(cfg.get("users"), ctx.get("user"), "user") if ctx.get("user") else {}
    if not cluster.get("server"):
        raise KubeconfigError(f"cluster {ctx.get('cluster')!r} has no server")

    def data_or_file(data_key: str, file_key: str, holder: dict) -> bytes | None:
        if holder.get(data_key):
            return base64.b64decode(holder[data_key])
        if holder.get(file_key):
            p = Path(holder[file_key])
            return (p if p.is_absolute() else base_dir / p).read_bytes()
        return None

    if user.get("exec") or user.get("auth-provider"):
        raise KubeconfigError("exec/auth-provider credential plugins are not supported by the orchestrator; use a cert or token kubeconfig")
    token = user.get("token")
    if not token and user.get("tokenFile"):
        tf = Path(user["tokenFile"])
        token = (tf if tf.is_absolute() else base_dir / tf).read_text().strip()
    ca = data_or_file("certificate-authority-data", "certificate-authority", cluster)
    return ClusterAuth(
        server=str(cluster["server"]).rstrip("/"),
        ca_pem=ca.decode() if ca else None,
        insecure=bool(cluster.get("insecure-skip-tls-verify")),
        tls_server_name=cluster.get("tls-server-name"),
        cert_pem=data_or_file("client-certificate-data", "client-certificate", user),
        key_pem=data_or_file("client-key-data", "client-key", user),
        token=token,
        context=ctx_name,
    )


def _yq(s: str) -> str:
    return json.dumps(s)


def render_pinned_kubeconfig(auth: ClusterAuth, context_name: str = "rkpg-target", user_name: str = "rkpg-admin") -> str:
    """Single-context block-YAML kubeconfig pinned to one resolved ClusterAuth."""
    lines = ["apiVersion: v1", "kind: Config", f"current-context: {_yq(context_name)}", "clusters:",
             f"- name: {_yq('rkpg-target')}", "  cluster:", f"    server: {_yq(auth.server)}"]
    if auth.ca_pem:
        lines.append(f"    certificate-authority-data: {base64.b64encode(auth.ca_pem.encode()).decode()}")
    if auth.insecure:
        lines.append("    insecure-skip-tls-verify: true")
    if auth.tls_server_name:
        lines.append(f"    tls-server-name: {_yq(auth.tls_server_name)}")
    lines += ["contexts:", f"- name: {_yq(context_name)}", "  context:", f"    cluster: {_yq('rkpg-target')}",
              f"    user: {_yq(user_name)}", "users:", f"- name: {_yq(user_name)}", "  user:"]
    has_user = False
    if auth.cert_pem:
        lines.append(f"    client-certificate-data: {base64.b64encode(auth.cert_pem).decode()}")
        has_user = True
    if auth.key_pem:
        lines.append(f"    client-key-data: {base64.b64encode(auth.key_pem).decode()}")
        has_user = True
    if auth.token:
        lines.append(f"    token: {_yq(auth.token)}")
        has_user = True
    if not has_user:
        lines[-1] = "  user: {}"
    return "\n".join(lines) + "\n"


def render_token_kubeconfig(auth: ClusterAuth, token: str, user_name: str) -> str:
    """Block-YAML kubeconfig with the admin kubeconfig's cluster and a bearer token user."""
    token_auth = ClusterAuth(
        server=auth.server, ca_pem=auth.ca_pem, insecure=auth.insecure,
        tls_server_name=auth.tls_server_name, token=token, context="rkpg-restricted",
    )
    return render_pinned_kubeconfig(token_auth, context_name="rkpg-restricted", user_name=user_name)


def _check_not_symlink(path: Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise HarnessError(f"refusing to write through symlink destination: {path}")


class PublishError(HarnessError):
    """``write_private`` failed AFTER ``os.replace`` (the destination already holds the new bytes, but their
    durability is unconfirmed)."""


def _fsync_dir(path: Path) -> None:
    """``fsync`` a directory; every failure (open or sync) propagates."""
    dfd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def write_private(path: Path, data: str | bytes, mode: int = 0o600, commit_guard: Any = None,
                  on_replaced: Callable[[tuple[int, int]], None] | None = None) -> Path:
    """Atomically write ``data`` to ``path`` via an exclusively created 0600 temp file (no symlink following).

    ``commit_guard`` (a context manager) wraps exactly the commit: ``os.replace`` + directory ``fsync``. A guard
    that raises on entry -- or from its ``precommit()``, called immediately before ``os.replace`` -- aborts the
    commit and leaves ``path`` untouched. ``on_replaced`` receives the ``(st_dev, st_ino)`` of the file now at
    ``path`` as soon as ``os.replace`` succeeded. A failure to open or ``fsync`` the directory after the replace
    raises :class:`PublishError` -- it is never suppressed."""
    path = Path(path)
    _check_not_symlink(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = data.encode("utf-8") if isinstance(data, str) else data
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    tmp: Path | None = None
    fd = -1
    for _ in range(16):
        cand = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(cand, flags, mode)
            tmp = cand
            break
        except FileExistsError:
            continue
    if tmp is None or fd < 0:
        raise HarnessError(f"failed to allocate exclusive temp file for {path}")
    try:
        view = memoryview(raw)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise HarnessError(f"short write to {tmp}")
            view = view[n:]
        os.fsync(fd)
        tst = os.fstat(fd)
        os.close(fd)
        fd = -1
        os.chmod(tmp, mode)
        with commit_guard if commit_guard is not None else contextlib.nullcontext():
            _check_not_symlink(path)
            if commit_guard is not None and hasattr(commit_guard, "precommit"):
                commit_guard.precommit()
            os.replace(tmp, path)
            tmp = None
            if on_replaced is not None:
                on_replaced((tst.st_dev, tst.st_ino))
            try:
                _fsync_dir(path.parent)
            except OSError as e:
                raise PublishError(f"{path} replaced but its directory could not be fsynced: {type(e).__name__}: {e}") from e
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
    return path


# ---------------------------------------------------------------------------
# Pinned private directories (fd-anchored; immune to renames under --work-dir)
# ---------------------------------------------------------------------------

_DIR_OPEN_FLAGS = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
                   | getattr(os, "O_CLOEXEC", 0))
_PROC_SELF_FD = Path("/proc/self/fd")
MAX_REMOVE_DEPTH = 64


def fd_mount_id(fd: int) -> int | None:
    """Linux mount ID of an open fd (from ``/proc/self/fdinfo``); None where it cannot be read."""
    try:
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii", errors="replace") as f:
            for line in f:
                if line.startswith("mnt_id:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


@dataclass
class PinnedDir:
    """A private directory held open (``O_DIRECTORY|O_NOFOLLOW``) since the moment this run created it.

    ``base`` names it through ``/proc/self/fd/<fd>``, so every later path operation -- and every driver started
    with ``pass_fds=(fd,)`` -- reaches THIS directory even if its pathname under ``--work-dir`` is renamed or
    replaced. ``path`` is the creation-time pathname (display only); ``name`` its entry in the parent directory.
    ``(dev, ino)`` and ``mnt_id`` are the identity removal re-verifies."""
    path: Path
    name: str
    fd: int
    dev: int
    ino: int
    mnt_id: int | None

    @property
    def base(self) -> Path:
        pinned = _PROC_SELF_FD / str(self.fd)
        return pinned if _PROC_SELF_FD.is_dir() else self.path

    def is_at(self, st: os.stat_result) -> bool:
        return (st.st_dev, st.st_ino) == (self.dev, self.ino)

    def close(self) -> None:
        if self.fd >= 0:
            fd, self.fd = self.fd, -1
            os.close(fd)


def _listdir_fd(fd: int) -> list[str]:
    """Entries of the directory open as ``fd``, read through a FRESH open file description (``openat(fd, ".")``):
    ``os.listdir(fd)`` shares -- and leaves at EOF -- the pinned fd's directory offset, so a second listing of
    the same fd would silently come back empty."""
    lfd = os.open(".", _DIR_OPEN_FLAGS, dir_fd=fd)
    try:
        return os.listdir(lfd)
    finally:
        os.close(lfd)


def make_pinned_dir(parent_fd: int, prefix: str, parent_display: Path) -> PinnedDir:
    """Exclusively create (``mkdirat``) a fresh 0700 directory in ``parent_fd`` and pin it with an fd; the opened
    directory must be the empty, caller-owned, 0700 directory just created."""
    for _ in range(16):
        name = f"{prefix}{os.urandom(6).hex()}"
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            continue
        fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
        try:
            os.fchmod(fd, 0o700)
            st = os.fstat(fd)
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700
                    or _listdir_fd(fd)):
                raise HarnessError(f"freshly created private directory {parent_display / name} was tampered with")
        except BaseException:
            os.close(fd)
            raise
        return PinnedDir(Path(parent_display) / name, name, fd, st.st_dev, st.st_ino, fd_mount_id(fd))
    raise HarnessError(f"could not create a private directory in {parent_display}")


def _empty_dir_fd(fd: int, dev: int, mnt_id: int | None, depth: int = 0) -> None:
    """Delete every entry of the directory open as ``fd`` via ``unlinkat``/``rmdir`` relative to dir fds only:
    symlinks are unlinked (never followed), and each descent re-checks ``(st_dev, st_ino)`` of the opened child
    against its ``lstat`` and refuses to cross a mount (device or mount-ID change)."""
    if depth > MAX_REMOVE_DEPTH:
        raise HarnessError(f"refusing to remove a directory tree deeper than {MAX_REMOVE_DEPTH} levels")
    for name in _listdir_fd(fd):
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode):
            os.unlink(name, dir_fd=fd)
            continue
        if st.st_dev != dev:
            raise HarnessError(f"refusing to cross a mount point at {name!r} while removing credentials")
        cfd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=fd)
        try:
            cst = os.fstat(cfd)
            if (cst.st_dev, cst.st_ino) != (st.st_dev, st.st_ino):
                raise HarnessError(f"directory entry {name!r} was swapped during credential removal")
            if mnt_id is not None and fd_mount_id(cfd) != mnt_id:
                raise HarnessError(f"refusing to cross a mount (mount ID change) at {name!r} while removing credentials")
            _empty_dir_fd(cfd, dev, mnt_id, depth + 1)
        finally:
            os.close(cfd)
        os.rmdir(name, dir_fd=fd)


def remove_pinned_dir(parent: PinnedDir, child: PinnedDir) -> None:
    """Remove ``child`` (an entry of ``parent``) and all it contains strictly through the pinned fds, then PROVE
    the removal: the entry must still be the pinned ``(st_dev, st_ino)`` right before ``rmdir`` (relative to the
    parent fd) and ``fstat(child.fd).st_nlink`` must be 0 afterwards. Idempotent; raises on anything unproven."""
    if os.fstat(child.fd).st_nlink == 0:
        return
    _empty_dir_fd(child.fd, child.dev, child.mnt_id)
    try:
        st = os.stat(child.name, dir_fd=parent.fd, follow_symlinks=False)
    except FileNotFoundError:
        raise HarnessError(f"pinned directory {child.path} is no longer at its entry {child.name!r}") from None
    if not child.is_at(st):
        raise HarnessError(f"entry {child.name!r} no longer is the pinned directory {child.path}; refusing to remove it")
    os.rmdir(child.name, dir_fd=parent.fd)
    nlink = os.fstat(child.fd).st_nlink
    if nlink != 0:
        raise HarnessError(f"{child.path} still linked after removal (st_nlink={nlink})")


# ---------------------------------------------------------------------------
# Minimal stdlib HTTPS client (identity, RBAC setup, cleanup)
# ---------------------------------------------------------------------------

class _SNIConnection(http.client.HTTPSConnection):
    """HTTPSConnection whose TLS server name may differ from the dialled host (kubeconfig tls-server-name)."""

    def __init__(self, host: str, port: int, sni: str, **kw: Any) -> None:
        super().__init__(host, port, **kw)
        self._sni = sni

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni)


class KubeHTTP:
    def __init__(self, auth: ClusterAuth, secrets_dir: Path, timeout: float = 20.0) -> None:
        u = urlsplit(auth.server)
        if u.scheme != "https":
            raise KubeconfigError(f"refusing non-TLS server URL {auth.server!r}")
        self.host = u.hostname or ""
        self.port = u.port or 443
        self.prefix = u.path.rstrip("/")
        self.timeout = timeout
        self.token = auth.token
        ctx = ssl.create_default_context(cadata=auth.ca_pem) if auth.ca_pem else ssl.create_default_context()
        if auth.insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if auth.cert_pem and auth.key_pem:
            d = Path(tempfile.mkdtemp(prefix="tls-", dir=secrets_dir))
            os.chmod(d, 0o700)
            crt, key = write_private(d / "client.crt", auth.cert_pem), write_private(d / "client.key", auth.key_pem)
            try:
                ctx.load_cert_chain(crt, key)
            finally:
                crt.unlink()
                key.unlink()
        ctx.set_alpn_protocols(["http/1.1"])
        self.ctx = ctx
        self.sni = auth.tls_server_name or self.host

    def request(self, method: str, path: str, body: Any = None, content_type: str = "application/json",
                timeout: float | None = None) -> tuple[int, Any]:
        conn = _SNIConnection(self.host, self.port, self.sni, context=self.ctx, timeout=timeout or self.timeout)
        headers = {"Accept": "application/json", "User-Agent": "rk-client-libs-polyglot/1"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = content_type
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        try:
            conn.request(method, self.prefix + path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
        finally:
            conn.close()
        try:
            parsed: Any = json.loads(raw) if raw else None
        except ValueError:
            parsed = raw.decode("utf-8", "replace")
        return resp.status, parsed


def classify_identity(version: Any) -> str:
    """``rustkube`` only when ``/version`` carries both RustKube identity fields."""
    if isinstance(version, dict) and all(version.get(k) == v for k, v in RUSTKUBE_IDENTITY.items()):
        return "rustkube"
    return "other"


# ---------------------------------------------------------------------------
# Booting the shipped server
# ---------------------------------------------------------------------------

def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


RELEASE_VERSION_RE = re.compile(
    r"^rustkube-server-single\s+\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?\s+\(kubernetes\s+v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?\)$"
)


def profile_hint(path: Path) -> str:
    parts = set(Path(path).resolve().parts)
    if "debug" in parts:
        return "debug"
    if "release" in parts:
        return "release"
    return "unknown"


def elf_release_check(path: Path) -> dict[str, Any]:
    """Inspect ELF headers/sections in pure Python; release binaries must be stripped ELF with no debug sections."""
    try:
        data = Path(path).read_bytes()
    except OSError as e:
        return {"is_elf": False, "stripped": False, "has_symtab": False, "has_debug_sections": False, "reason": str(e)}
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return {"is_elf": False, "stripped": False, "has_symtab": False, "has_debug_sections": False,
                "reason": "not an ELF binary"}
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return {"is_elf": False, "stripped": False, "has_symtab": False, "has_debug_sections": False,
                "reason": f"unsupported ELF class={ei_class} data={ei_data}"}
    end = "<" if ei_data == 1 else ">"
    if ei_class == 2:
        if len(data) < 64:
            return {"is_elf": False, "stripped": False, "has_symtab": False, "has_debug_sections": False,
                    "reason": "truncated ELF64 header"}
        e_shoff, = struct.unpack_from(end + "Q", data, 40)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 58)
        sh_fmt, sh_min = end + "IIQQQQIIQQ", 64
    else:
        e_shoff, = struct.unpack_from(end + "I", data, 32)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 46)
        sh_fmt, sh_min = end + "IIIIIIIIII", 40

    has_symtab = False
    has_debug = False
    if e_shoff > 0 and e_shentsize >= sh_min:
        if e_shnum == 0 and e_shoff + sh_min <= len(data):
            s0 = struct.unpack_from(sh_fmt, data, e_shoff)
            e_shnum = s0[5]
            if e_shstrndx == 0xFFFF:
                e_shstrndx = s0[6]
        if e_shnum > 0 and e_shoff + e_shnum * e_shentsize <= len(data):
            shdrs = [struct.unpack_from(sh_fmt, data, e_shoff + idx * e_shentsize) for idx in range(e_shnum)]
            shstr = b""
            if 0 <= e_shstrndx < len(shdrs):
                so, ss = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
                if so + ss <= len(data):
                    shstr = data[so:so + ss]
            for sh in shdrs:
                sh_name, sh_type = sh[0], sh[1]
                name = ""
                if shstr and sh_name < len(shstr):
                    end_nul = shstr.find(b"\x00", sh_name)
                    raw_name = shstr[sh_name:] if end_nul < 0 else shstr[sh_name:end_nul]
                    name = raw_name.decode("utf-8", "replace")
                if sh_type == 2 or name == ".symtab":  # SHT_SYMTAB
                    has_symtab = True
                if name.startswith((".debug_", ".zdebug_")):
                    has_debug = True
        else:
            return {"is_elf": False, "stripped": False, "has_symtab": False, "has_debug_sections": False,
                    "reason": "invalid ELF section table"}
    stripped = not has_symtab and not has_debug
    reasons = []
    if has_symtab:
        reasons.append("unstripped (.symtab present)")
    if has_debug:
        reasons.append("debug sections present")
    return {"is_elf": True, "stripped": stripped, "has_symtab": has_symtab, "has_debug_sections": has_debug,
            "reason": "; ".join(reasons)}


def check_release_version_output(text: str) -> tuple[bool, str]:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    if not lines:
        return False, "--version produced no output"
    low = text.lower()
    for bad in ("debug", "dirty", "unknown"):
        if bad in low:
            return False, f"--version contains forbidden marker {bad!r}: {lines[0]!r}"
    if not RELEASE_VERSION_RE.match(lines[0]):
        return False, f"--version output {lines[0]!r} does not match release format"
    return True, ""


def inspect_binary_provenance(path: Path, run: Callable[[list[str]], str] | None = None) -> dict[str, Any]:
    hint = profile_hint(path)
    elf = elf_release_check(path)
    ver_out = (run or _cmd_out)([str(path), "--version"])
    ver_ok, ver_reason = check_release_version_output(ver_out)
    problems = []
    if hint == "debug":
        problems.append("binary path indicates debug profile")
    if not elf.get("is_elf"):
        problems.append(elf.get("reason") or "not an ELF binary")
    elif not elf.get("stripped") or elf.get("has_debug_sections"):
        problems.append(elf.get("reason") or "ELF is not stripped release")
    if not ver_ok:
        problems.append(ver_reason)
    return {
        "profile_hint": hint,
        "elf": elf,
        "version_output": ver_out.splitlines()[0].strip() if ver_out.strip() else "",
        "release_provenance": not problems,
        "release_provenance_reason": "; ".join(problems),
    }


def _group_member_states(pgid: int) -> list[str] | None:
    """Linux ``/proc`` states of every process whose pgrp is ``pgid``; None when ``/proc`` is unavailable."""
    try:
        entries = os.listdir("/proc")
    except OSError:
        return None
    states: list[str] = []
    for e in entries:
        if not e.isdigit():
            continue
        try:
            with open(f"/proc/{e}/stat", "rb") as f:
                data = f.read()
        except OSError:
            continue
        fields = data[data.rfind(b")") + 2:].split()
        if len(fields) > 2 and fields[2].isdigit() and int(fields[2]) == pgid:
            states.append(fields[0].decode("ascii", "replace"))
    return states


def _process_group_alive(pgid: int) -> bool:
    """True while any member of process group ``pgid`` is still running (``killpg(pgid, 0)`` succeeds and, where
    ``/proc`` can tell, at least one member is not an already-dead zombie awaiting its reaper)."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    states = _group_member_states(pgid)
    if not states:
        return True  # killpg says a member exists; be conservative when /proc cannot show it
    return any(st != "Z" for st in states)


LEADER_RUNNING, LEADER_EXITED, LEADER_LOST = "running", "exited", "lost"
_LEADER_LOST_ATTR = "_rkpg_leader_lost"


def _leader_state(proc: subprocess.Popen) -> str:
    """``running`` / ``exited`` (an unreaped zombie) / ``lost``, WITHOUT reaping: ``waitid(..., WNOWAIT)`` leaves
    the zombie in place, so its PID -- and with it the numeric PGID the harness signals -- cannot be recycled. A
    leader reaped behind our back (``ECHILD``: an external ``waitpid``, auto-reaping under ``SIGCHLD=SIG_IGN``, or a
    ``Popen.returncode`` set before the teardown's own final reap) is ``lost``: its PGID may already belong to
    someone else, so it must never be signalled again."""
    if getattr(proc, _LEADER_LOST_ATTR, False):
        return LEADER_LOST
    if proc.returncode is not None:
        return LEADER_LOST
    try:
        info = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        setattr(proc, _LEADER_LOST_ATTR, True)
        return LEADER_LOST
    return LEADER_RUNNING if info is None else LEADER_EXITED


def _leader_exited(proc: subprocess.Popen) -> bool:
    """True once ``proc`` is no longer running (an unreaped zombie, or ``lost``) -- never reaps it."""
    return _leader_state(proc) != LEADER_RUNNING


def _leader_unreaped(proc: subprocess.Popen) -> bool:
    """Proof that ``proc`` is still OUR unreaped child (running or a zombie), i.e. its PGID is still reserved."""
    return _leader_state(proc) != LEADER_LOST


def reset_sigchld() -> Any:
    """Restore the default SIGCHLD disposition (and unblock it) so children stay zombies until WE reap them: an
    inherited ``SIG_IGN`` makes the kernel auto-reap them, releasing PGIDs the harness still means to signal.
    Returns the previous handler (None when not on the main thread)."""
    if threading.current_thread() is not threading.main_thread():
        return None
    prev = signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    if hasattr(signal, "pthread_sigmask"):
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGCHLD})
    return prev


_TEARDOWN_DONE = "_rkpg_teardown_done"


def stop_process_group(proc: subprocess.Popen | None, grace: float = 5.0,
                       kill_wait: float = 10.0, poll_interval: float = 0.05) -> tuple[int | None, bool]:
    """Tear down the WHOLE process group led by ``proc`` (spawned with ``start_new_session=True``).

    SIGTERM the group, wait up to ``grace`` for every member to exit, then SIGKILL the group and wait up to
    ``kill_wait``. The leader is never reaped while this runs: an exited leader stays a zombie, which keeps its
    PID/PGID reserved, so every ``killpg`` (including the ``killpg(pgid, 0)`` liveness probes) can only reach this
    run's group. Only after the group is confirmed empty is the leader reaped -- exactly once, as the final step --
    and the result memoized on ``proc``, so any later call is a guaranteed no-op that signals nothing. Every
    ``killpg`` (signal or probe) is preceded by proof that the leader is still our unreaped child
    (:func:`_leader_unreaped`); a leader reaped elsewhere (``lost``) is never signalled -- its PGID may already
    belong to someone else -- and the teardown is memoized as FAILED.
    Returns ``(leader returncode, group_gone)``; ``group_gone`` is False when the bounded teardown failed."""
    if proc is None:
        return None, True
    done = getattr(proc, _TEARDOWN_DONE, None)
    if done is not None:
        return done

    def lost() -> tuple[int | None, bool]:
        setattr(proc, _LEADER_LOST_ATTR, True)
        setattr(proc, _TEARDOWN_DONE, (proc.returncode, False))
        return proc.returncode, False

    def alive() -> bool | None:
        """Group liveness probed only while the leader provably reserves the PGID; None once it is lost."""
        if not _leader_unreaped(proc):
            return None
        return _process_group_alive(pgid)

    pgid = proc.pid
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, kill_wait)):
        state = alive()
        if state is None:
            return lost()
        if not state:
            break
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            break
        except PermissionError:
            pass
        deadline = time.monotonic() + wait
        while True:
            state = alive()
            if state is None:
                return lost()
            if not state:
                break
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            time.sleep(min(poll_interval, rem))
    state = alive()
    if state is None:
        return lost()
    if state or not _leader_exited(proc):
        return None, False  # leader left unreaped: its PGID stays reserved, so a retry is still safe
    proc.wait()  # the one and only reap
    setattr(proc, _TEARDOWN_DONE, (proc.returncode, True))
    return proc.returncode, True


class BootedServer:
    BIN = "rustkube-server-single"

    def __init__(self, bin_dir: Path, run_dir: Path, fake_runtime: bool, extra_args: list[str], ready_timeout: float,
                 display_run_dir: Path | None = None, secrets_dir: Path | None = None,
                 display_secrets_dir: Path | None = None) -> None:
        """``run_dir``/``secrets_dir`` are the pinned (``/proc/self/fd``) directories every orchestrator-side access
        goes through; the server itself is handed their real pathnames (``display_*``). If a pathname is swapped, the
        server writes elsewhere and the orchestrator, reading only the pinned directories, never becomes ready (FAIL).

        The server's ``--data-dir`` (admin kubeconfig, cluster CA key, every credential it persists) lives INSIDE the
        pinned secrets directory, so the fd-anchored, ``st_nlink``-proven credential removal that gates ``PASS``
        removes it too, after the server stopped and before the verdict is published."""
        self.bin = Path(bin_dir) / self.BIN
        if not self.bin.is_file() or not os.access(self.bin, os.X_OK):
            raise HarnessError(f"{self.bin} is missing or not executable (build it with `tools/lib/build-rk.sh --default-profile gate`, which prints the bin dir)")
        shown = Path(display_run_dir or run_dir)
        cred_dir = Path(secrets_dir or run_dir)
        cred_shown = (Path(display_secrets_dir) if display_secrets_dir is not None
                      else (cred_dir if secrets_dir is not None else shown))
        self.work = run_dir
        self.data_dir = cred_dir / "server-data"
        self.kubeconfig = self.data_dir / "admin.kubeconfig"
        self.log_path = run_dir / "server.log"
        self.log_display = shown / "server.log"
        self.port = free_port()
        self.cmd = [str(self.bin), "server", "--single-node", "--data-dir", str(cred_shown / "server-data"),
                    "--bind-addr", f"127.0.0.1:{self.port}", "--metrics-bind-addr", f"127.0.0.1:{free_port()}",
                    "--node-name", "rkpg-node"]
        if fake_runtime:
            self.cmd.append("--fake-runtime")
        self.cmd += list(extra_args)
        self.ready_timeout = ready_timeout
        self.proc: subprocess.Popen | None = None
        self.group_gone = True
        self.stopped = False
        self.exit_code: int | None = None

    def info(self) -> dict:
        prov = inspect_binary_provenance(self.bin)
        return {"path": str(self.bin), "sha256": sha256_file(self.bin), "profile_hint": prov["profile_hint"],
                "release_provenance": prov["release_provenance"],
                "release_provenance_reason": prov["release_provenance_reason"],
                "elf": prov["elf"], "version_output": prov["version_output"],
                "argv": [Path(self.cmd[0]).name] + self.cmd[1:], "log": str(self.log_display)}

    def start(self, secrets_dir: Path) -> KubeHTTP:
        if self.data_dir.exists() or self.kubeconfig.exists():
            raise HarnessError(f"refusing to reuse non-fresh server data dir {self.data_dir}")
        os.mkdir(self.data_dir, 0o700)
        # Signals are only latched from before Popen until the handle is in self.proc (which stop() tears down).
        _defer_signals()
        try:
            with open(self.log_path, "ab") as log:
                self.proc = subprocess.Popen(self.cmd, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                             start_new_session=True)
        finally:
            latched = _undefer_signals()
        expected_server = f"https://127.0.0.1:{self.port}"
        deadline = time.monotonic() + self.ready_timeout
        last = "kubeconfig not written yet"
        try:
            if latched is not None:
                raise _SignalInterrupt(latched)
            while time.monotonic() < deadline:
                if _leader_exited(self.proc):  # never reap here: stop() still has to signal the group
                    raise HarnessError(f"{self.BIN} exited during startup; see {self.log_display}")
                if self.kubeconfig.is_symlink():
                    raise HarnessError(f"refusing symlinked server kubeconfig {self.kubeconfig}")
                if self.kubeconfig.is_file() and self.kubeconfig.stat().st_size > 0:
                    try:
                        auth = resolve_auth(load_kubeconfig(self.kubeconfig), self.kubeconfig.parent)
                        u = urlsplit(auth.server)
                        if u.scheme != "https" or u.hostname != "127.0.0.1" or u.port != self.port:
                            last = f"kubeconfig server {auth.server!r} != expected {expected_server!r}"
                        else:
                            kube = KubeHTTP(auth, secrets_dir, timeout=5)
                            st, _ = kube.request("GET", "/readyz")
                            if st == 200:
                                return kube
                            last = f"/readyz HTTP {st}"
                    except (OSError, HarnessError, ValueError, ssl.SSLError) as e:
                        last = f"{type(e).__name__}: {e}"
                time.sleep(0.25)
            raise HarnessError(f"{self.BIN} not ready after {self.ready_timeout}s (last: {last}); see {self.log_display}")
        except BaseException:
            self.stop()
            raise

    def stop(self) -> int | None:
        """Idempotent: once the group is gone and the leader reaped, later calls signal nothing."""
        if self.stopped:
            return self.exit_code
        rc, gone = stop_process_group(self.proc, grace=20.0)
        self.group_gone = gone
        if gone:
            self.stopped, self.exit_code = True, rc
        return rc


# ---------------------------------------------------------------------------
# Language toolchains and drivers
# ---------------------------------------------------------------------------

def _version_tuple(text: str) -> tuple[int, ...]:
    m = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", text)
    return tuple(int(x) for x in m.groups() if x is not None) if m else ()


def _cmd_out(argv: list[str], timeout: float = 30) -> str:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (p.stdout + p.stderr).strip()


def detect_toolchain(lang: str, minimums: dict[str, str], which: Callable[[str], str | None] = shutil.which,
                     run: Callable[[list[str]], str] = _cmd_out) -> tuple[bool, dict, str]:
    """Returns (available, info, reason-if-missing)."""
    info: dict[str, Any] = {}

    def need(tool: str, version_argv: list[str], parse: Callable[[str], tuple[int, ...]]) -> str | None:
        path = which(tool)
        if not path:
            return f"toolchain missing: {tool} not on PATH"
        ver = parse(run([path, *version_argv]))
        info[tool] = {"path": path, "version": ".".join(map(str, ver)) or "unknown"}
        if not ver:
            return f"toolchain missing: {tool} reports no usable version" + (" (no .NET SDK installed)" if tool == "dotnet" else "")
        want = _version_tuple(minimums.get(tool, "0"))
        if not ver or ver < want:
            return f"toolchain too old: {tool} {info[tool]['version']} < {minimums.get(tool)}"
        return None

    if lang == "python":
        info["python"] = {"path": sys.executable, "version": ".".join(map(str, sys.version_info[:3]))}
        if sys.version_info[:2] < _version_tuple(minimums.get("python", "3.9")):
            return False, info, f"toolchain too old: python {info['python']['version']}"
        try:
            import venv  # noqa: F401
        except ImportError:
            return False, info, "toolchain missing: python venv module"
        return True, info, ""
    checks: list[tuple[str, list[str], Callable[[str], tuple[int, ...]]]]
    if lang == "js":
        checks = [("node", ["--version"], _version_tuple), ("npm", ["--version"], _version_tuple)]
    elif lang == "java":
        checks = [("java", ["-version"], lambda s: _version_tuple(s.split('version', 1)[-1]) if "version" in s else ()),
                  ("mvn", ["--version"], lambda s: _version_tuple(s.split("Maven", 1)[-1]) if "Maven" in s else ())]
    elif lang == "csharp":
        def sdk(s: str) -> tuple[int, ...]:
            vers = [_version_tuple(line) for line in s.splitlines() if re.match(r"\s*\d+\.\d+\.\d+", line)]
            return max(vers) if vers else ()
        checks = [("dotnet", ["--list-sdks"], sdk)]
        minimums = {**minimums, "dotnet": minimums.get("dotnet_sdk", "8")}
    else:
        return False, info, f"unknown language {lang!r}"
    for tool, argv, parse in checks:
        why = need(tool, argv, parse)
        if why:
            return False, info, why
    return True, info, ""


def tree_hash(root: Path, skip: tuple[str, ...] = ("node_modules", "target", "bin", "obj", "__pycache__")) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in skip for part in rel.parts) or not p.is_file():
            continue
        h.update(str(rel).encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()[:16]


def _run_logged(argv: list[str], cwd: Path, log: Path, timeout: float, env: dict[str, str],
                active_procs: list[subprocess.Popen] | None = None, teardown_errors: list[str] | None = None,
                pass_fds: tuple[int, ...] = ()) -> int:
    """Run ``argv`` as its own process group, logging to ``log``; returns the leader's exit code (124 on timeout).

    The leader is waited for WITHOUT being reaped. When it exits, its group is drained (SIGTERM/SIGKILL of any
    descendant still running) before the leader is reaped; a descendant that outlived the leader fails the run
    (non-zero return + ``teardown_errors``). ``proc`` leaves ``active_procs`` only once its group is confirmed
    gone; a group that survives teardown (also on timeout or interruption) stays there and is recorded in
    ``teardown_errors``, so ``finish()`` retries it and the failure stays visible.

    SIGTERM/SIGINT are only latched (never raised) from before ``Popen`` until ``proc`` is registered in
    ``active_procs``: a signal in between would otherwise unwind with a live, untracked process group. The latched
    signal is raised right after registration, inside the block that drains the group."""
    with open(log, "ab") as f:
        f.write(f"\n$ {' '.join(shlex.quote(a) for a in argv)}  (cwd={cwd})\n".encode())
        f.flush()
        _defer_signals()
        try:
            proc = subprocess.Popen(argv, cwd=cwd, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                    env=env, start_new_session=True, pass_fds=tuple(pass_fds))
            if active_procs is not None:
                active_procs.append(proc)
        finally:
            latched = _undefer_signals()

        def note(msg: str) -> None:
            f.write(f"\n[orchestrator] {msg}\n".encode())
            f.flush()
            if teardown_errors is not None:
                teardown_errors.append(msg)

        def drain(grace: float, when: str) -> tuple[int | None, bool]:
            rc, gone = stop_process_group(proc, grace=grace)
            if gone:
                if active_procs is not None and proc in active_procs:
                    active_procs.remove(proc)
            elif getattr(proc, _LEADER_LOST_ATTR, False):
                note(f"leader_lost: process group {proc.pid} of {Path(argv[0]).name!r} lost its leader to a reap outside "
                     f"the harness ({when}); its PGID is never signalled and teardown failed")
            else:
                note(f"process group {proc.pid} of {Path(argv[0]).name!r} survived SIGTERM+SIGKILL teardown ({when})")
            return rc, gone

        try:
            if latched is not None:
                raise _SignalInterrupt(latched)
            deadline = time.monotonic() + timeout
            while not _leader_exited(proc):
                rem = deadline - time.monotonic()
                if rem <= 0:
                    f.write(f"\n[orchestrator] timed out after {timeout}s\n".encode())
                    drain(0.5, "timeout")
                    return 124
                time.sleep(min(0.05, rem))
            lingering = _leader_unreaped(proc) and _process_group_alive(proc.pid)
            rc, gone = drain(2.0, "after leader exit")
            if lingering:
                note(f"{Path(argv[0]).name!r} exited (rc={rc}) but left descendant processes running in its process "
                     f"group {proc.pid}; they were terminated and the run fails")
            if rc is None or not gone or lingering:
                return rc if rc else 1
            return rc
        except BaseException:
            drain(2.0, "interrupted")
            raise


TMP_ENV_KEYS: tuple[str, ...] = ("TMPDIR", "TMP", "TEMP")


def _tmp_env(tmp_dir: Path) -> dict[str, str]:
    """Every temp-dir knob the four runtimes read: TMPDIR (Python ``tempfile``, Node ``os.tmpdir``, .NET
    ``Path.GetTempPath``), TMP/TEMP, and ``java.io.tmpdir`` (the JVM ignores TMPDIR)."""
    d = str(tmp_dir)
    return {**{k: d for k in TMP_ENV_KEYS}, "JAVA_TOOL_OPTIONS": f"-Djava.io.tmpdir={d}"}


def make_private_tmp(parent: Path, name: str = "driver-tmp") -> Path:
    """Exclusively create a mode-0700 temp directory for driver subprocesses inside ``parent``."""
    d = Path(parent) / name
    os.mkdir(d, 0o700)
    os.chmod(d, 0o700)
    return d


NONCE_ENV = "RKPG_NAMESPACE_NONCE"


def driver_env(tmp_dir: Path, nonce: str | None = None) -> dict[str, str]:
    """Minimal driver environment whose temp directory is ``tmp_dir`` (inside the private run directory), so SDK
    temp credential files (e.g. the Python client's client-key temp files) never land in the ambient TMPDIR.
    ``nonce`` (env ``RKPG_NAMESPACE_NONCE``, never argv) is the per-run secret every driver puts on its namespace
    as :data:`NONCE_LABEL`, so cleanup can prove ownership even if the driver dies right after creating it."""
    keep = ("PATH", "HOME", "LANG", "LC_ALL", "JAVA_HOME", "MAVEN_OPTS", "M2_HOME", "DOTNET_ROOT",
            "NUGET_PACKAGES", "npm_config_cache", "PIP_INDEX_URL", "PIP_CACHE_DIR", "PYTHONOPTIMIZE",
            "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update({"DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1", "PYTHONDONTWRITEBYTECODE": "1"})
    env.update(_tmp_env(tmp_dir))
    if nonce:
        env[NONCE_ENV] = nonce
    return env


def prepare_driver(lang: str, cache: Path, log: Path, timeout: float, env: dict[str, str],
                   active_procs: list[subprocess.Popen] | None = None,
                   teardown_errors: list[str] | None = None) -> list[str]:
    """Builds/installs the pinned client for `lang` (cached by content hash) and returns the driver argv prefix."""
    src = HERE / "drivers" / lang
    tmp = cache / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    env = {**env, **_tmp_env(tmp)}  # package managers unpack on the cache volume (no credentials are involved here)
    env.setdefault("NUGET_PACKAGES", str(cache / "nuget"))  # isolated, repeatable restore for the C# driver
    if lang == "python":
        venv = cache / f"python-{hashlib.sha256((src / 'requirements.txt').read_bytes()).hexdigest()[:16]}"
        py = venv / "bin" / "python"
        if not (venv / ".ready").is_file():
            shutil.rmtree(venv, ignore_errors=True)
            for argv in ([sys.executable, "-m", "venv", str(venv)],
                         [str(py), "-m", "pip", "install", "--disable-pip-version-check", "--no-input", "-q",
                          "-r", str(src / "requirements.txt")]):
                if _run_logged(argv, HERE, log, timeout, env, active_procs, teardown_errors) != 0:
                    raise HarnessError(f"python driver setup failed: {argv[1:3]}; see {log}")
            (venv / ".ready").write_text(utcnow())
        return [str(py), "-I", str(src / "driver.py")]
    build = cache / f"{lang}-{tree_hash(src)}"
    if not (build / ".ready").is_file():
        shutil.rmtree(build, ignore_errors=True)
        shutil.copytree(src, build, ignore=shutil.ignore_patterns("node_modules", "target", "bin", "obj"))
        if lang == "js":
            steps = [["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"]]
        elif lang == "java":
            steps = [["mvn", "-B", "-q", "package", "-DskipTests"]]
        elif lang == "csharp":
            # No persistent MSBuild/compiler servers: a build server outliving `dotnet build` would be a lingering
            # descendant of the build's process group and fail the run.
            steps = [["dotnet", "build", "PolyglotDriver.csproj", "-c", "Release", "-o", "out", "--nologo",
                      "--disable-build-servers"]]
        else:
            raise HarnessError(f"unknown language {lang}")
        for argv in steps:
            if _run_logged(argv, build, log, timeout, env, active_procs, teardown_errors) != 0:
                raise HarnessError(f"{lang} driver build failed ({argv[0]} {argv[1]}); see {log}")
        (build / ".ready").write_text(utcnow())
    if lang == "js":
        return ["node", str(build / "driver.mjs")]
    if lang == "java":
        cp = (build / "target" / "classpath.txt").read_text().strip()
        return ["java", "-cp", f"{build / 'target' / 'classes'}{os.pathsep}{cp}", "dev.rustkube.polyglot.Driver"]
    return ["dotnet", str(build / "out" / "PolyglotDriver.dll")]


# ---------------------------------------------------------------------------
# Result validation
# ---------------------------------------------------------------------------

@dataclass
class LangContext:
    lang: str
    namespace: str
    run_id: str
    expected_client_version: str
    identity: dict
    skip_pod_io: bool


def _ev(step: dict) -> dict:
    ev = step.get("evidence")
    return ev if isinstance(ev, dict) else {}


def _expected_rbac_user(run_id: str) -> str:
    return f"system:serviceaccount:{NS_PREFIX}rbac-{run_id}:{RBAC_SA}"


def _check_not_found_evidence(ev: dict, _c: LangContext) -> str | None:
    if (type(ev.get("status")) is int and ev.get("status") == 404
            and ev.get("apiVersion") == "v1"
            and ev.get("kind") == "Status"
            and ev.get("status_field") == "Failure"
            and ev.get("reason") == "NotFound"
            and type(ev.get("code")) is int and ev.get("code") == 404):
        return None
    return (f"expected full 404 NotFound Status (apiVersion=v1 kind=Status status=Failure reason=NotFound code=404), "
            f"got status={ev.get('status')!r} apiVersion={ev.get('apiVersion')!r} kind={ev.get('kind')!r} "
            f"status_field={ev.get('status_field')!r} reason={ev.get('reason')!r} code={ev.get('code')!r}")


def _check_rbac_evidence(ev: dict, c: LangContext) -> str | None:
    want_user = _expected_rbac_user(c.run_id)
    if (ev.get("status") == 403 and ev.get("reason") == "Forbidden"
            and ev.get("authenticated") is True
            and ev.get("username") == want_user
            and ev.get("username") != "system:anonymous"
            and ev.get("message_names_user") is True):
        return None
    return (f"RBAC negative check needs an authenticated 403 Forbidden for {want_user!r}, "
            f"got status={ev.get('status')!r} reason={ev.get('reason')!r} "
            f"authenticated={ev.get('authenticated')!r} username={ev.get('username')!r} "
            f"message_names_user={ev.get('message_names_user')!r}")


EVIDENCE_RULES: dict[str, Callable[[dict, LangContext], str | None]] = {
    "version": lambda ev, c: None if ev.get("gitCommit") == c.identity.get("gitCommit") and ev.get("compiler") == c.identity.get("compiler")
    else f"client saw gitCommit={ev.get('gitCommit')!r} compiler={ev.get('compiler')!r}, target is "
         f"{c.identity.get('gitCommit')!r}/{c.identity.get('compiler')!r}",
    "discovery": lambda ev, c: None if ev.get("has_core_v1") is True and ev.get("has_apps") is True and ev.get("has_configmaps") is True
    else "discovery evidence lacks core v1 / apps group / configmaps resource",
    "openapi_v3": lambda ev, c: None if ev.get("configmap_schema") is True else "OpenAPI v3 ConfigMap schema not loaded",
    "namespace_create": lambda ev, c: None if ev.get("namespace") == c.namespace and isinstance(ev.get("uid"), str) and bool(ev.get("uid"))
    and type(ev.get("http_status")) is int and ev.get("http_status") == 201 and ev.get("nonce_label_verified") is True
    else f"driver created {ev.get('namespace')!r} (uid={ev.get('uid')!r}, http_status={ev.get('http_status')!r}, "
         f"nonce_label_verified={ev.get('nonce_label_verified')!r}), expected {c.namespace!r} with non-empty uid from a "
         "201 Created carrying this run's nonce label",
    "configmap_crud": lambda ev, c: None if ev.get("deleted") is True and ev.get("created_rv") and ev.get("updated_rv")
    and ev.get("created_rv") != ev.get("updated_rv") else "CRUD evidence missing delete or resourceVersion change",
    "not_found_status": _check_not_found_evidence,
    "list_pagination": lambda ev, c: None if type(ev.get("pages")) is int and ev["pages"] >= 3
    and type(ev.get("items")) is int and ev["items"] == 5 and ev.get("terminated") is True
    else f"pagination evidence pages={ev.get('pages')!r} items={ev.get('items')!r} terminated={ev.get('terminated')!r}",
    "watch_resume": lambda ev, c: None if ev.get("first_event_type") == "ADDED" and ev.get("resumed_event_type") == "MODIFIED"
    and isinstance(ev.get("resume_from_rv"), str) and ev.get("resume_from_rv") else "watch resume evidence missing ADDED->MODIFIED from a resourceVersion",
    "patch_merge": lambda ev, c: None if ev.get("content_type") == "application/merge-patch+json" and ev.get("verified") is True
    else "merge patch evidence wrong",
    "patch_strategic": lambda ev, c: None if ev.get("content_type") == "application/strategic-merge-patch+json" and ev.get("verified") is True
    else "strategic merge patch evidence wrong",
    "patch_apply": lambda ev, c: None if ev.get("content_type") == "application/apply-patch+yaml" and ev.get("operation") == "Apply"
    and ev.get("manager") == f"rk-polyglot-{c.lang}" else "server-side apply evidence lacks Apply managedFields for this driver",
    "rbac_forbidden": _check_rbac_evidence,
    "pod_logs": lambda ev, c: None if ev.get("marker_found") is True else "pod log marker not found",
    "pod_exec": lambda ev, c: None if ev.get("marker_found") is True and type(ev.get("exit_code")) is int and ev.get("exit_code") == 0
    else f"exec evidence requires stdout marker_found=True and exit_code=0, got marker_found={ev.get('marker_found')!r} exit_code={ev.get('exit_code')!r}",
    "namespace_delete": lambda ev, c: None if ev.get("namespace") == c.namespace and ev.get("accepted") is True
    and isinstance(ev.get("uid"), str) and bool(ev.get("uid")) else "namespace delete not accepted with recorded uid",
}


def validate_result(result: Any, c: LangContext) -> list[str]:
    """Every reason the driver result must not be trusted; empty means structurally valid."""
    if not isinstance(result, dict):
        return ["driver result is not a JSON object"]
    problems = []
    for key, want in (("schema", RESULT_SCHEMA), ("lang", c.lang), ("namespace", c.namespace), ("run_id", c.run_id)):
        if result.get(key) != want:
            problems.append(f"result {key}={result.get(key)!r}, expected {want!r}")
    if result.get("client_version") != c.expected_client_version:
        problems.append(f"client_version {result.get('client_version')!r} != pinned {c.expected_client_version!r}")
    steps = result.get("steps")
    if not isinstance(steps, list):
        return problems + ["result has no steps list"]
    seen: dict[str, dict] = {}
    for s in steps:
        if not isinstance(s, dict) or not isinstance(s.get("name"), str):
            problems.append("malformed step entry")
            continue
        if s["name"] in seen:
            problems.append(f"duplicate step {s['name']!r}")
        seen[s["name"]] = s
        if s.get("status") not in STEP_STATUSES:
            problems.append(f"step {s['name']!r} has invalid status {s.get('status')!r}")
    for name in REQUIRED_STEPS:
        if name not in seen:
            problems.append(f"missing required step {name!r}")
    for name in seen:
        if name not in REQUIRED_STEPS:
            problems.append(f"unknown step {name!r}")
    for name, s in seen.items():
        if s.get("status") == "skipped" and not (c.skip_pod_io and name in POD_IO_STEPS):
            problems.append(f"step {name!r} skipped without an operator-requested skip")
        if not c.skip_pod_io and name in POD_IO_STEPS and s.get("status") == "skipped":
            problems.append(f"step {name!r} skipped although pod I/O was required")
        if s.get("status") == "pass" and name in EVIDENCE_RULES:
            why = EVIDENCE_RULES[name](_ev(s), c)
            if why:
                problems.append(f"step {name!r} claims pass but {why}")
    nc = seen.get("namespace_create")
    nd = seen.get("namespace_delete")
    if nc and nd and nc.get("status") == "pass" and nd.get("status") == "pass":
        if _ev(nc).get("uid") != _ev(nd).get("uid"):
            problems.append(f"step 'namespace_delete' uid={_ev(nd).get('uid')!r} != created uid={_ev(nc).get('uid')!r}")
    return problems


def _step_label(step: dict, idx: int) -> str:
    """A printable, hashable, sortable name for a driver step even when ``name`` is missing or not a string."""
    name = step.get("name")
    return name if isinstance(name, str) and name else f"<malformed step #{idx}: name={name!r}>"[:200]


def summarize_language(rc: int | None, result: Any, problems: list[str]) -> tuple[str, list[str]]:
    """(status, reasons) where status is pass | fail | pending. Total over arbitrary driver JSON: steps with
    a missing/non-string ``name`` or a non-string ``status`` never raise and always make the language fail."""
    reasons = [str(p) for p in problems]
    steps = result.get("steps") if isinstance(result, dict) and isinstance(result.get("steps"), list) else []
    statuses: dict[str, Any] = {}
    for idx, s in enumerate(steps):
        if not isinstance(s, dict):
            continue
        label = _step_label(s, idx)
        if label != s.get("name") and not any("malformed step" in r for r in reasons):
            reasons.append("malformed step entry")
        st = s.get("status")
        statuses[label] = st if isinstance(st, str) else repr(st)
    failed = sorted(n for n, st in statuses.items() if st == "fail")
    if failed:
        reasons.append(f"failed steps: {', '.join(failed)}")
    if rc is None:
        reasons.append("driver did not run")
    elif rc != 0 and not failed:
        reasons.append(f"driver exited rc={rc}")
    elif rc == 0 and failed:
        reasons.append("driver exited 0 despite failed steps")
    if reasons:
        return "fail", reasons
    if any(st in ("pending", "skipped") for st in statuses.values()):
        return "pending", [f"non-pass steps: {', '.join(sorted(n for n, st in statuses.items() if st != 'pass'))}"]
    return "pass", []


def count_ready_nodes(nodes: Any) -> int:
    items = nodes.get("items") if isinstance(nodes, dict) else None
    n = 0
    for node in items if isinstance(items, list) else []:
        conds = ((node or {}).get("status") or {}).get("conditions") or [] if isinstance(node, dict) else []
        n += any(isinstance(c, dict) and c.get("type") == "Ready" and c.get("status") == "True" for c in conds)
    return n


def ledger_entries(lang: str, result: Any) -> list[dict]:
    out: list[dict] = []
    steps = result.get("steps") if isinstance(result, dict) else None
    for idx, s in enumerate(steps if isinstance(steps, list) else []):
        if isinstance(s, dict) and s.get("status") in ("pending", "skipped"):
            out.append({"lang": lang, "step": _step_label(s, idx), "status": s.get("status"),
                        "http_status": _ev(s).get("http_status"), "detail": str(s.get("detail") or "")[:500]})
    return out


def compute_verdict(report: dict) -> tuple[str, list[str], bool, list[str]]:
    """(verdict, reasons, counts_for_gate, gate_blockers) from a filled report."""
    reasons: list[str] = []
    if report.get("refused"):
        return "REFUSED", [report["refused"]], False, ["target refused"]
    for err in report.get("errors") or []:
        reasons.append(err)
    pre = report.get("preflight") or {}
    if pre.get("rbac", {}).get("ok") is not True:
        reasons.append(f"preflight RBAC check failed: {pre.get('rbac', {}).get('reason', 'not run')}")
    if (report.get("cleanup") or {}).get("ok") is not True:
        reasons.append(f"cleanup incomplete: {(report.get('cleanup') or {}).get('errors') or 'not run'}")
    creds = report.get("secrets_dir_removal") if isinstance(report.get("secrets_dir_removal"), dict) else {}
    if creds.get("removed") is not True:
        reasons.append(f"local credential removal not confirmed: {creds.get('error') or 'not run'}")
    langs = report.get("languages") or {}
    requested = report.get("requested_langs") or []
    for lang in requested:
        st = (langs.get(lang) or {}).get("status")
        if st == "fail":
            reasons.append(f"{lang}: " + "; ".join((langs.get(lang) or {}).get("reasons") or ["failed"]))
        elif st not in ("pass", "pending", "skipped"):
            reasons.append(f"{lang}: no result")
    if reasons:
        verdict = "FAIL"
    elif not requested:
        verdict, reasons = "FAIL", ["no languages requested"]
    elif any((langs.get(lang) or {}).get("status") in ("pending", "skipped") for lang in requested) or report.get("pending_ledger"):
        verdict = "INCOMPLETE"
        reasons = [f"{e['lang']}/{e['step']}: {e['status']} ({e['detail']})" for e in report.get("pending_ledger") or []]
    else:
        verdict = "PASS"
    blockers = []
    if verdict != "PASS":
        blockers.append(f"verdict {verdict}")
    missing = [lang for lang in LANGS if lang not in requested]
    if missing:
        blockers.append(f"languages not requested: {', '.join(missing)}")
    tgt = report.get("target") or {}
    if report.get("allow_control"):
        blockers.append("--allow-control passed (control runs never count for the gate)")
    if tgt.get("kind") != "rustkube":
        blockers.append(f"target kind {tgt.get('kind')!r} is not rustkube")
    if tgt.get("mode") != "boot":
        blockers.append("target not booted from the shipped rustkube-server-single (--bin-dir)")
    sb = tgt.get("server_binary") or {}
    if sb.get("profile_hint") == "debug":
        blockers.append("server binary is a debug build")
    elif tgt.get("mode") == "boot" and sb.get("release_provenance") is not True:
        why = sb.get("release_provenance_reason") or f"profile_hint={sb.get('profile_hint')!r}"
        blockers.append(f"server binary lacks positive release provenance ({why})")
    if report.get("driver_overrides"):
        blockers.append(f"driver overrides in use: {', '.join(sorted(report['driver_overrides']))}")
    if report.get("skip_pod_io"):
        blockers.append("pod logs/exec skipped (--skip-pod-io)")
    return verdict, reasons, not blockers, blockers


# ---------------------------------------------------------------------------
# Redaction, namespaces, cleanup
# ---------------------------------------------------------------------------

_REDACT_RES = [
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)((?:token|client-key-data|password)[\"']?\s*[:=]\s*[\"']?)[^\s\"',]{8,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
]


def redact(text: str, secrets_list: list[str]) -> str:
    for s in secrets_list:
        if s:
            text = text.replace(s, "<redacted>")
            esc = json.dumps(s)[1:-1]
            if esc != s:
                text = text.replace(esc, "<redacted>")
    for rx in _REDACT_RES:
        text = rx.sub(lambda m: (m.group(1) if m.groups() else "") + "<redacted>", text)
    return text


# Key names whose whole value is a credential. Matched per word of the key (split on ``-``/``_``/``.``/space and
# camelCase), so ``access_token``/``clientSecret``/``Authorization`` match but ``restricted_list_secrets_status``
# does not; compound names are matched on the separator-free lowercase key.
SENSITIVE_KEY_WORDS = frozenset({"password", "passwd", "passphrase", "pwd", "token", "secret", "authorization",
                                 "credential", "credentials", "cookie", "apikey", "privatekey"})
SENSITIVE_KEY_COMPOUNDS = ("clientkeydata", "clientkey", "certificateauthoritydata", "clientcertificatedata",
                           "privatekey", "apikey", "accesskey", "secretkey", "bearertoken", "authtoken")


def key_words(key: str) -> list[str]:
    """Lowercase words of a mapping key, split on separators, camelCase AND acronym boundaries:
    ``IDToken`` -> ``id token``, ``DBPassword`` -> ``db password``, ``JWTSecret`` -> ``jwt secret``,
    ``APIKey`` -> ``api key``, ``clientSecret`` -> ``client secret``."""
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", key)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s)
    return [w for w in re.split(r"[\s._\-/:]+", s.lower()) if w]


def sensitive_key(key: Any) -> bool:
    """True when a mapping key names a credential (its entire value must be redacted)."""
    if not isinstance(key, str):
        return False
    if any(w in SENSITIVE_KEY_WORDS for w in key_words(key)):
        return True
    flat = re.sub(r"[^a-z0-9]", "", key.lower())
    return any(c in flat for c in SENSITIVE_KEY_COMPOUNDS)


def redact_obj(obj: Any, secrets_list: list[str]) -> Any:
    """Recursively redact a JSON-like structure: every string (values AND keys) loses known secret values and
    credential patterns, and the ENTIRE value under a credential-named key (:func:`sensitive_key`; scalar or nested)
    becomes ``"<redacted>"``. Redacting the decoded strings before ``json.dumps`` keeps escaping intact (redacting
    serialized JSON can eat a ``\\"`` and corrupt it)."""
    if isinstance(obj, str):
        return redact(obj, secrets_list)
    if isinstance(obj, dict):
        return {redact(str(k), secrets_list): ("<redacted>" if sensitive_key(k) and v is not None else redact_obj(v, secrets_list))
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v, secrets_list) for v in obj]
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    return redact(str(obj), secrets_list)


def _reject_json_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


def dumps_redacted_json(obj: Any, secrets_list: list[str], indent: int | None = 2) -> str:
    """Redact on the data structure, serialize, and prove the payload parses BEFORE anyone writes it."""
    payload = json.dumps(redact_obj(obj, secrets_list), indent=indent, sort_keys=True, allow_nan=False)
    json.loads(payload, parse_constant=_reject_json_constant)  # raises ValueError instead of publishing invalid JSON
    return payload


def publish_json(path: Path, obj: Any, secrets_list: list[str]) -> tuple[str, Any]:
    """Redact -> serialize -> validate -> exclusive temp + full write + fsync -> ``os.replace``.
    Returns ``(payload, parsed)``; ``path`` is never replaced by anything that is not valid, redacted JSON."""
    payload = dumps_redacted_json(obj, secrets_list)
    parsed = json.loads(payload)
    write_private(path, payload + "\n")
    return payload, parsed


def redact_file_in_place(path: Path, secrets_list: list[str]) -> str:
    """Read, redact, and atomically rewrite a file on disk; returns the redacted text."""
    _check_not_symlink(path)
    text = redact(path.read_text(encoding="utf-8", errors="replace"), secrets_list)
    write_private(path, text)
    return text


def _unlink_rejected(path: Path) -> None:
    """Remove a rejected driver result so its raw (unredacted) bytes never stay on disk."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def redact_json_file_in_place(path: Path, secrets_list: list[str],
                              on_parsed: Callable[[Any], None] | None = None) -> Any:
    """Parse a driver's JSON result (strict: invalid UTF-8 and ``NaN``/``Infinity`` rejected -- never decoded with
    replacement characters), redact it structurally, invoke ``on_parsed`` with the redacted object BEFORE rewriting
    (so a validated creation UID is bound even if the rewrite fails with ``ENOSPC``/``EIO``), atomically rewrite it
    as valid JSON and return the redacted object. A result that fails to decode, parse, redact, serialize or be
    rewritten is UNLINKED (raw driver output can hold credentials no pattern knows) and a ``ValueError`` raised."""
    _check_not_symlink(path)
    try:
        raw = path.read_bytes().decode("utf-8", errors="strict")
        obj = json.loads(raw, parse_constant=_reject_json_constant)
        payload = dumps_redacted_json(obj, secrets_list)
        redacted = json.loads(payload)
        if on_parsed is not None:
            on_parsed(redacted)
        write_private(path, payload + "\n")
        return redacted
    except FileNotFoundError:
        raise
    except BaseException as e:
        _unlink_rejected(path)
        if isinstance(e, Exception) and not isinstance(e, ValueError):
            raise ValueError(f"driver result rejected and removed: {type(e).__name__}: {e}") from e
        raise


def lang_namespace(lang: str, run_id: str) -> str:
    return f"{NS_PREFIX}{lang}-{run_id}"


def owned_namespace(name: str, run_id: str) -> bool:
    """Only namespaces this run created (prefix + run id suffix) may ever be deleted."""
    return isinstance(name, str) and name.startswith(NS_PREFIX) and name.endswith("-" + run_id) and len(name) <= 63


def _meta_of(body: Any) -> dict | None:
    """``metadata`` of an API object, or None when the response is not a well-formed object."""
    if not isinstance(body, dict):
        return None
    meta = body.get("metadata")
    return meta if isinstance(meta, dict) else None


def _dig(obj: Any, *keys: str) -> Any:
    """``obj[k1][k2]...`` through dicts only; None as soon as any level is missing or not an object."""
    for k in keys:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(k)
    return obj


def _labels_of(meta: dict) -> dict:
    labels = meta.get("labels")
    return labels if isinstance(labels, dict) else {}


def _delete_options_for_uid(uid: str) -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid}}


@dataclass
class NamespaceLedger:
    """Which namespaces this run may delete.

    * ``created``: name -> UID from a ``201 Created`` this run received (orchestrator POST, or a driver's
      passing ``namespace_create`` evidence for its own POST).
    * ``uncertain``: name -> per-run secret nonce for creations whose outcome is unknown: orchestrator POSTs
      answered by anything but ``201`` with a UID (``200``, 5xx, a transport error), and every language namespace,
      registered BEFORE its driver starts (drivers label it with the nonce they get via ``RKPG_NAMESPACE_NONCE``);
      adopted at cleanup only if a GET shows ``NONCE_LABEL == nonce`` and the run label.
    * ``foreign``: names that answered ``409 AlreadyExists`` or already existed before their driver ran; these
      are NEVER adopted or deleted, whatever UID a driver later claims for them.
    * ``reported``: name -> the UID a driver reported for its own ``201 Created`` namespace, kept EVEN WHEN live
      ownership verification fails. It is an immutable constraint on that name at cleanup: no other UID (a
      replacement recreated under the same name, even with this run's labels and nonce) is ever adopted or deleted,
      and while the reported UID is still present cleanup confirms its disappearance or fails.
    """
    nonce: str
    created: dict[str, str] = field(default_factory=dict)
    uncertain: dict[str, str] = field(default_factory=dict)
    foreign: set[str] = field(default_factory=set)
    reported: dict[str, str] = field(default_factory=dict)

    def record_created(self, name: str, uid: Any) -> None:
        if name in self.foreign or not isinstance(uid, str) or not uid:
            return
        self.created[name] = uid
        self.uncertain.pop(name, None)

    def record_foreign(self, name: str) -> None:
        self.foreign.add(name)
        self.created.pop(name, None)
        self.uncertain.pop(name, None)
        self.reported.pop(name, None)


def _valid_uid(uid: Any) -> bool:
    """A UID usable as identity proof: a non-empty, non-blank string."""
    return isinstance(uid, str) and bool(uid.strip())


def _uid_gone(status: int, meta: dict | None, expected_uid: str) -> bool | None:
    """Whether the object that had ``expected_uid`` is proven gone: True on HTTP 404 or a well-formed object whose
    ``metadata.uid`` is a DIFFERENT non-empty string; False while it still carries ``expected_uid``; None when the
    answer proves nothing (non-200, malformed body, missing/empty/non-string UID) -- a protocol error, never "gone"."""
    if status == 404:
        return True
    if status != 200 or meta is None:
        return None
    cur = meta.get("uid")
    if not _valid_uid(cur):
        return None
    return cur != expected_uid


def cleanup_namespaces(kube: KubeHTTP, run_id: str, known_uids: dict[str, str],
                       known_sas: list[tuple[str, str, str]] | None = None,
                       delete_timeout: float = 60.0, poll_interval: float = 0.25,
                       uncertain: dict[str, str] | None = None, foreign: set[str] | frozenset[str] = frozenset(),
                       reported: dict[str, str] | None = None) -> dict:
    """Delete ONLY ServiceAccounts and Namespaces this run provably created, verifying run label and
    passing DeleteOptions.preconditions.uid, and polling GET until each owned UID disappears.

    A namespace is a target only when its UID came from this run's own ``201 Created`` (``known_uids``) or
    when its creation was uncertain and a GET shows this run's secret nonce label (``uncertain``). Names in
    ``foreign`` (409 AlreadyExists / pre-existing) are never deleted. Namespaces that merely carry the run
    label are never adopted: they are reported (``unadopted``) and fail cleanup instead.

    Disappearance of an owned UID (initial GET, the GET after a ``409`` DELETE, post-delete polling) is certified
    ONLY by HTTP ``404`` or a well-formed object with a DIFFERENT non-empty string UID (:func:`_uid_gone`); a missing,
    empty or non-string UID is a protocol error. A known owned UID that is still present -- also when its run label
    was altered (``refused``) -- fails cleanup. Every resource is cleaned independently: an exception for one
    (transport error, harness bug) is recorded and cleanup carries on with all the others.

    ``reported`` (name -> driver-reported ``201 Created`` UID, kept even when live verification failed) constrains
    every action on that name to exactly that UID: a different live UID proves the original gone and the replacement
    is NEVER adopted or deleted (not even when it carries this run's nonce and run label); while the reported UID is
    still present it is deleted (``preconditions.uid`` = that UID) only on nonce proof, otherwise cleanup waits for it
    to disappear and FAILS if it is still present at the deadline -- also when its labels were stripped."""
    out: dict[str, Any] = {"deleted": [], "already_gone": [], "refused": [], "unadopted": [], "errors": []}

    def refuse(name: str) -> None:
        if name not in out["refused"]:
            out["refused"].append(name)

    def isolated(what: str, fn: Callable[[], None]) -> None:
        try:
            fn()
        except Exception as e:  # noqa: BLE001 - one resource's failure never skips the independent others
            out["errors"].append(f"{what}: {type(e).__name__}: {e}")

    def clean_sa(sa_ns: str, sa_name: str, sa_uid: str) -> None:
        path = f"/api/v1/namespaces/{quote(sa_ns)}/serviceaccounts/{quote(sa_name)}"
        st, body = kube.request("GET", path)
        meta = _meta_of(body)
        gone = _uid_gone(st, meta, sa_uid)
        if gone is None:
            out["errors"].append(f"get serviceaccount {sa_ns}/{sa_name}: HTTP {st} (malformed or unexpected response; "
                                 "no valid uid proves it gone)")
            return
        if gone:
            return
        if _labels_of(meta).get(RUN_LABEL) != run_id:
            refuse(f"{sa_ns}/{sa_name}")
            out["errors"].append(f"serviceaccount {sa_ns}/{sa_name} (uid={sa_uid}) created by this run is still present "
                                 "but its run label was altered; refusing to delete it")
            return
        d_st, _ = kube.request("DELETE", path, _delete_options_for_uid(sa_uid))
        if d_st not in (200, 202, 404, 409):
            out["errors"].append(f"delete serviceaccount {sa_ns}/{sa_name}: HTTP {d_st}")

    for sa_ns, sa_name, sa_uid in known_sas or []:
        if not owned_namespace(sa_ns, run_id) or not _valid_uid(sa_uid):
            refuse(f"{sa_ns}/{sa_name}")
            continue
        isolated(f"cleanup serviceaccount {sa_ns}/{sa_name}", lambda a=sa_ns, b=sa_name, c=sa_uid: clean_sa(a, b, c))

    reported = {ns: uid for ns, uid in (reported or {}).items() if _valid_uid(uid)}
    targets: dict[str, str] = {}
    for ns, uid in (known_uids or {}).items():
        if not owned_namespace(ns, run_id) or ns in foreign:
            refuse(ns)
        elif ns in reported and reported[ns] != uid:
            refuse(ns)
            out["errors"].append(f"namespace {ns}: created uid {uid} differs from the driver-reported uid "
                                 f"{reported[ns]}; refusing to delete either")
        elif _valid_uid(uid):
            targets[ns] = uid

    def await_gone(path: str, expected_uid: str, last_st: int) -> tuple[bool, str]:
        """Poll GET until ``expected_uid`` provably disappears (404, or a different valid UID) or the deadline passes.
        Returns ``(gone, detail of the last response)``."""
        deadline = time.monotonic() + delete_timeout
        last_phase, last_problem = None, ""
        gone_now = False
        while True:
            p_st, p_body = kube.request("GET", path)
            last_st = p_st
            p_meta = _meta_of(p_body)
            p_gone = _uid_gone(p_st, p_meta, expected_uid)
            if p_gone is True:
                gone_now = True
                break
            if p_gone is None:
                last_problem = "; last response malformed (no valid uid)"
            else:
                status = p_body.get("status") if isinstance(p_body, dict) else None
                last_phase = status.get("phase") if isinstance(status, dict) else None
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            time.sleep(min(poll_interval, rem))
        return gone_now, f"last HTTP {last_st}, phase={last_phase!r}{last_problem}"

    # Driver-reported UIDs: the reported UID is the ONLY identity ever acted on for that name.
    def settle_reported(ns: str, uid: str, nonce: str | None) -> None:
        path = f"/api/v1/namespaces/{quote(ns)}"
        g_st, g_body = kube.request("GET", path)
        meta = _meta_of(g_body)
        gone = _uid_gone(g_st, meta, uid)
        if gone is None:
            out["errors"].append(f"get namespace {ns} (driver-reported uid={uid}): HTTP {g_st} (malformed or unexpected "
                                 "response; no valid uid proves it gone)")
            return
        if gone:
            out["already_gone"].append(ns)  # any live object under this name is a replacement: never adopted/deleted
            return
        labels = _labels_of(meta)
        if nonce and labels.get(NONCE_LABEL) == nonce and labels.get(RUN_LABEL) == run_id:
            targets[ns] = uid  # the reported UID itself, now proven ours: deleted with preconditions.uid == uid
            return
        gone_now, detail = await_gone(path, uid, g_st)
        if gone_now:
            out["already_gone"].append(ns)
        else:
            refuse(ns)
            out["errors"].append(f"namespace {ns} (driver-reported uid={uid}) is still present without this run's nonce "
                                 f"label after {delete_timeout}s; not deleted (ownership unproven) ({detail})")

    # Uncertain creations: adopt only on proof of this run's secret nonce (never on name/run label alone).
    def adopt(ns: str, nonce: str) -> None:
        g_st, g_body = kube.request("GET", f"/api/v1/namespaces/{quote(ns)}")
        if g_st == 404:
            out["already_gone"].append(ns)
            return
        meta = _meta_of(g_body)
        if g_st != 200 or meta is None:
            out["errors"].append(f"get namespace {ns} (uncertain creation): HTTP {g_st} (malformed or unexpected response)")
            return
        labels = _labels_of(meta)
        uid = meta.get("uid")
        if labels.get(NONCE_LABEL) != nonce or labels.get(RUN_LABEL) != run_id:
            refuse(ns)
        elif not _valid_uid(uid):
            out["errors"].append(f"get namespace {ns} (uncertain creation): carries this run's nonce but no valid uid")
        else:
            targets[ns] = uid

    for ns in sorted(set(uncertain or {}) | set(reported)):
        nonce = (uncertain or {}).get(ns)
        if ns in targets:
            continue
        if not owned_namespace(ns, run_id) or ns in foreign:
            refuse(ns)
            continue
        if ns in reported:
            isolated(f"cleanup namespace {ns} (driver-reported uid)", lambda a=ns, b=reported[ns], c=nonce: settle_reported(a, b, c))
        elif not nonce:
            refuse(ns)
        else:
            isolated(f"cleanup namespace {ns} (uncertain creation)", lambda a=ns, b=nonce: adopt(a, b))

    # Leftover detection only: anything carrying the run label that is not a verified target is reported.
    def leftovers() -> None:
        st, body = kube.request("GET", f"/api/v1/namespaces?labelSelector={quote(RUN_LABEL + '=' + run_id)}")
        items = body.get("items") if isinstance(body, dict) else None
        if st != 200 or not isinstance(items, list):
            out["errors"].append(f"list namespaces by run label: HTTP {st} (malformed or unexpected response)")
            return
        for item in items:
            meta = _meta_of(item)
            if meta is None:
                out["errors"].append("list namespaces by run label: malformed item (no metadata object)")
                continue
            name = meta.get("name")
            labels = _labels_of(meta)
            if not isinstance(name, str) or not name or name in targets or name in out["refused"]:
                continue
            if not owned_namespace(name, run_id) or labels.get(RUN_LABEL) != run_id or name in foreign:
                refuse(name)
                continue
            if name not in out["unadopted"]:
                out["unadopted"].append(name)
                out["errors"].append(f"namespace {name} carries this run's label but was not provably created by "
                                     "this run (no 201 Created UID, no nonce); refusing to delete it")
    isolated("list namespaces by run label", leftovers)

    def clean_target(ns: str, expected_uid: str) -> None:
        path = f"/api/v1/namespaces/{quote(ns)}"
        g_st, g_body = kube.request("GET", path)
        meta = _meta_of(g_body)
        gone = _uid_gone(g_st, meta, expected_uid)
        if gone is None:
            out["errors"].append(f"get namespace {ns}: HTTP {g_st} (malformed or unexpected response; no valid uid "
                                 "proves it gone)")
            return
        if gone:
            out["already_gone"].append(ns)
            return
        if _labels_of(meta).get(RUN_LABEL) != run_id:
            refuse(ns)
            out["errors"].append(f"namespace {ns} (uid={expected_uid}) created by this run is still present but its run "
                                 "label was altered; refusing to delete it")
            return

        d_st, _ = kube.request("DELETE", path, _delete_options_for_uid(expected_uid))
        if d_st == 404:
            out["already_gone"].append(ns)
            return
        if d_st == 409:
            c_st, c_body = kube.request("GET", path)
            c_gone = _uid_gone(c_st, _meta_of(c_body), expected_uid)
            if c_gone is True:
                out["already_gone"].append(ns)
            elif c_gone is None:
                out["errors"].append(f"delete namespace {ns}: HTTP 409 conflict, then GET HTTP {c_st} (malformed or "
                                     "unexpected response; no valid uid proves it gone)")
            else:
                out["errors"].append(f"delete namespace {ns}: HTTP 409 conflict while uid still matches")
            return
        if d_st not in (200, 202):
            out["errors"].append(f"delete namespace {ns}: HTTP {d_st}")
            return

        # Poll GET until the owned UID provably disappears (404, or a different valid UID).
        gone_now, detail = await_gone(path, expected_uid, d_st)
        if gone_now:
            out["deleted"].append(ns)
        else:
            out["errors"].append(f"delete namespace {ns} (uid={expected_uid}) timed out after {delete_timeout}s ({detail})")

    for ns in sorted(targets):
        if not owned_namespace(ns, run_id) or ns in foreign:
            refuse(ns)
            continue
        isolated(f"cleanup namespace {ns}", lambda a=ns, b=targets[ns]: clean_target(a, b))
    out["ok"] = not out["errors"]
    return out


def preflight_rbac(kube: KubeHTTP, auth: ClusterAuth, run_id: str, out_dir: Path, secrets_dir: Path,
                   ledger: NamespaceLedger | None = None) -> tuple[dict, Path | None, str]:
    """Creates a namespace + ServiceAccount without grants, mints a token and proves via
    SelfSubjectReview + 403 error message that it authenticates as the SA (not system:anonymous)
    yet is forbidden from listing secrets.

    Namespace ownership goes into ``ledger``: ONLY ``201 Created`` with a UID -> created; ``409`` -> foreign
    (never deleted); a ``4xx`` rejection -> nothing recorded; anything else (``200``, ``5xx``, a transport error
    mid-POST, a 201 without a UID) -> uncertain, adopted only via the nonce label."""
    ns = f"{NS_PREFIX}rbac-{run_id}"
    expected_user = _expected_rbac_user(run_id)
    ledger = ledger if ledger is not None else NamespaceLedger(nonce=secrets.token_hex(16))
    res: dict[str, Any] = {"namespace": ns, "service_account": RBAC_SA, "expected_user": expected_user, "ok": False}
    ledger.uncertain[ns] = ledger.nonce  # registered BEFORE the POST: an exception mid-request stays uncertain
    # Signals stay latched from the POST until its outcome is in the ledger (bounded by the request timeout): a
    # SIGTERM/SIGINT can never land between the 201 and recording its UID, which would leave the name only nonce-
    # adoptable at cleanup.
    with _signals_deferred():
        st, body = kube.request("POST", "/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace",
                                                               "metadata": {"name": ns, "labels": {RUN_LABEL: run_id,
                                                                                                   NONCE_LABEL: ledger.nonce}}})
        ns_meta = _meta_of(body) if st == 201 else None
        ns_uid = ns_meta.get("uid") if ns_meta is not None else None
        if st == 409:
            ledger.record_foreign(ns)
        elif st == 201 and isinstance(ns_uid, str) and ns_uid:
            ledger.record_created(ns, ns_uid)
    if st == 409:
        res["reason"] = f"create namespace HTTP 409 AlreadyExists: {ns} pre-exists and will never be deleted by this run"
        return res, None, ""
    if st != 201:
        if 400 <= st < 500:
            ledger.uncertain.pop(ns, None)  # definitively rejected; nothing was created
        # Only ``201 Created`` proves THIS POST created the namespace. A ``200`` (or any other non-error answer)
        # may describe a namespace someone else owns: it stays ``uncertain`` and is deleted only on nonce proof.
        res["reason"] = (f"create namespace HTTP {st} (not 201 Created): ownership of {ns} unproven; it is deleted "
                         "only if it carries this run's secret nonce label")
        return res, None, ""
    if not isinstance(ns_uid, str) or not ns_uid:
        res["reason"] = "create namespace returned no metadata.uid"
        return res, None, ""
    res["namespace_uid"] = ns_uid

    st, sa_body = kube.request("POST", f"/api/v1/namespaces/{ns}/serviceaccounts",
                               {"apiVersion": "v1", "kind": "ServiceAccount",
                                "metadata": {"name": RBAC_SA, "labels": {RUN_LABEL: run_id}}})
    if st not in (200, 201):
        res["reason"] = f"create serviceaccount HTTP {st}"
        return res, None, ""
    sa_uid = _dig(sa_body, "metadata", "uid")
    if isinstance(sa_uid, str) and sa_uid:
        res["service_account_uid"] = sa_uid

    st, body = kube.request("POST", f"/api/v1/namespaces/{ns}/serviceaccounts/{RBAC_SA}/token",
                            {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"expirationSeconds": 3600}})
    token = _dig(body, "status", "token")
    if st not in (200, 201) or not isinstance(token, str) or not token:
        res["reason"] = f"TokenRequest HTTP {st} (no token)"
        res["http_status"] = st
        return res, None, ""
    path = write_private(out_dir / "restricted.kubeconfig", render_token_kubeconfig(auth, token, expected_user))
    restricted = KubeHTTP(ClusterAuth(server=auth.server, ca_pem=auth.ca_pem, insecure=auth.insecure,
                                      tls_server_name=auth.tls_server_name, token=token), secrets_dir)
    st_ssr, body_ssr = restricted.request("POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews",
                                          {"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"})
    actual_user = _dig(body_ssr, "status", "userInfo", "username")
    st_s, body_s = restricted.request("GET", f"/api/v1/namespaces/{ns}/secrets")
    reason = body_s.get("reason") if isinstance(body_s, dict) else None
    message = body_s.get("message") if isinstance(body_s, dict) and isinstance(body_s.get("message"), str) else ""
    names_user = expected_user in message and "system:anonymous" not in message
    res.update({
        "self_subject_review_status": st_ssr,
        "authenticated_user": actual_user,
        "restricted_list_secrets_status": st_s,
        "restricted_list_secrets_reason": reason,
        "restricted_list_secrets_names_user": names_user,
    })
    if st_ssr not in (200, 201) or actual_user != expected_user or actual_user == "system:anonymous":
        res["reason"] = (f"restricted token identity mismatch via SelfSubjectReview: HTTP {st_ssr} "
                         f"user={actual_user!r}, expected {expected_user!r}")
    elif st_s != 403 or reason != "Forbidden":
        res["reason"] = f"RBAC not enforced: restricted list secrets returned HTTP {st_s} reason={reason!r}"
    elif not names_user:
        res["reason"] = f"RBAC 403 message did not identify {expected_user!r} (possible anonymous fallback)"
    else:
        res["ok"] = True
    return res, path, token


# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------

def parse_langs(spec: str) -> list[str]:
    out: list[str] = []
    for raw in spec.split(","):
        name = raw.strip().lower()
        if not name:
            continue
        name = LANG_ALIASES.get(name, name)
        if name not in LANGS:
            raise ValueError(f"unknown language {raw.strip()!r} (choose from {', '.join(LANGS)})")
        if name not in out:
            out.append(name)
    if not out:
        raise ValueError("--langs selected no languages")
    return out


def parse_driver_overrides(items: list[str]) -> dict[str, list[str]]:
    out = {}
    for item in items or []:
        lang, sep, cmd = item.partition("=")
        lang = LANG_ALIASES.get(lang.strip().lower(), lang.strip().lower())
        if not sep or lang not in LANGS or not cmd.strip():
            raise ValueError(f"--driver-cmd expects LANG=COMMAND, got {item!r}")
        out[lang] = shlex.split(cmd)
    return out


def load_versions(path: Path = HERE / "versions.json") -> dict:
    data = json.loads(path.read_text())
    for lang in LANGS:
        if not (data.get("languages", {}).get(lang) or {}).get("version"):
            raise HarnessError(f"versions.json has no pinned version for {lang}")
    return data


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="run_polyglot.py", description="test-client-libs-polyglot orchestrator")
    tgt = ap.add_mutually_exclusive_group(required=True)
    tgt.add_argument("--bin-dir", type=Path, help="directory holding the shipped release rustkube-server-single to boot")
    tgt.add_argument("--kubeconfig", type=Path, help="existing cluster to test (RustKube unless --allow-control)")
    ap.add_argument("--context", help="kubeconfig context (default: current-context)")
    ap.add_argument("--fake-runtime", action="store_true", help="boot the server with --fake-runtime (needs --bin-dir)")
    ap.add_argument("--server-arg", action="append", default=[], help="extra argument for rustkube-server-single (repeatable)")
    ap.add_argument("--allow-control", action="store_true", help="allow a non-RustKube target (K3s control); never counts for the gate")
    ap.add_argument("--langs", default=",".join(LANGS), help="comma list of python,js,java,csharp (default: all four)")
    ap.add_argument("--report-out", type=Path, help="write the JSON report here (default: <work-dir>/report.json)")
    ap.add_argument("--work-dir", type=Path, help="scratch directory (default: a fresh temp dir)")
    ap.add_argument("--cache-dir", type=Path, default=Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "rustkube" / "client-libs-polyglot",
                    help="cache for pinned client installs/builds")
    ap.add_argument("--pod-image", default=DEFAULT_POD_IMAGE, help="image for the pod logs/exec steps (needs `sh` and `echo`)")
    ap.add_argument("--skip-pod-io", action="store_true", help="skip pod logs/exec (recorded in the ledger; never counts for the gate)")
    ap.add_argument("--ready-timeout", type=float, default=120.0)
    ap.add_argument("--prepare-timeout", type=float, default=1200.0)
    ap.add_argument("--driver-timeout", type=float, default=600.0)
    ap.add_argument("--cleanup-timeout", type=float, default=60.0)
    ap.add_argument("--require-gate", action="store_true", help="exit 4 when the run PASSes but does not count for the gate")
    ap.add_argument("--keep-work-dir", action="store_true")
    ap.add_argument("--driver-cmd", action="append", default=[], metavar="LANG=CMD",
                    help="TEST ONLY: replace a language driver; the run never counts for the gate")
    return ap


def _record_auth_secrets(auth: ClusterAuth, secret_values: list[str]) -> None:
    if auth.token:
        secret_values.append(auth.token)
    if auth.key_pem:
        secret_values.append(auth.key_pem.decode("utf-8", "replace"))
        secret_values.append(base64.b64encode(auth.key_pem).decode("ascii"))


class _SignalLatch:
    """SIGTERM/SIGINT handler. The FIRST signal raises :class:`_SignalInterrupt` exactly once to unwind the main
    flow into ordered teardown; it is recorded in ``pending``. Once ``raising`` is False (teardown) signals are only
    recorded -- never ignored, never lost -- and ``finish`` turns them into a non-PASS report and exit
    ``128 + signum``. Only after the report is committed (``absorbing``) are late signals merely noted in ``late``."""

    def __init__(self) -> None:
        self.raising = True
        self.absorbing = False
        self.pending: int | None = None
        self.late: int | None = None
        self.defer_depth = 0

    def record(self, signum: int) -> None:
        """Record ``signum`` without raising (a signal drained from the kernel queue with ``sigtimedwait``)."""
        if self.absorbing:
            if self.late is None:
                self.late = signum
        elif self.pending is None:
            self.pending = signum

    def __call__(self, signum: int, _frame: Any) -> None:
        if self.absorbing:
            if self.late is None:
                self.late = signum
            return
        if self.pending is None:
            self.pending = signum
        if self.raising and self.defer_depth == 0:
            self.raising = False
            raise _SignalInterrupt(signum)

    def defer(self) -> None:
        """Enter a section (child launch + registration) in which a signal is only latched, never raised."""
        self.defer_depth += 1

    def undefer(self) -> int | None:
        """Leave a deferred section; returns the signal the caller must now raise as :class:`_SignalInterrupt`
        (one latched while deferred and not yet raised), else None."""
        self.defer_depth = max(0, self.defer_depth - 1)
        if self.defer_depth == 0 and self.raising and self.pending is not None:
            self.raising = False
            return self.pending
        return None


# The latch of the run() in progress (main thread only); launch sections defer it via _defer_signals().
_ACTIVE_LATCH: _SignalLatch | None = None


def _defer_signals() -> None:
    if _ACTIVE_LATCH is not None:
        _ACTIVE_LATCH.defer()


def _undefer_signals() -> int | None:
    return _ACTIVE_LATCH.undefer() if _ACTIVE_LATCH is not None else None


@contextlib.contextmanager
def _signals_deferred() -> Any:
    """Latch-only SIGTERM/SIGINT for the body; a signal latched meanwhile is raised as :class:`_SignalInterrupt`
    when the body completes normally (never in the middle of it)."""
    _defer_signals()
    try:
        yield
    finally:
        sig = _undefer_signals()
    if sig is not None:
        raise _SignalInterrupt(sig)


_DEFERRED_SIGNALS = (signal.SIGTERM, signal.SIGINT)


def _block_signals() -> Any:
    """Block SIGTERM/SIGINT in this (main) thread; returns the previous mask, or None where unsupported. CPython's
    ``pthread_sigmask`` runs every Python handler already pending before it returns, so the latch is current."""
    if not hasattr(signal, "pthread_sigmask") or threading.current_thread() is not threading.main_thread():
        return None
    return signal.pthread_sigmask(signal.SIG_BLOCK, _DEFERRED_SIGNALS)


def _restore_signals(prev: Any) -> None:
    if prev is not None:
        signal.pthread_sigmask(signal.SIG_SETMASK, prev)


def _drain_pending_signal() -> int | None:
    """Consume (``sigtimedwait`` with a zero timeout) every SIGTERM/SIGINT queued in the kernel while they are
    blocked; returns the first one, or None when none is pending."""
    if not hasattr(signal, "sigpending") or not hasattr(signal, "sigtimedwait"):
        return None
    first: int | None = None
    while set(_DEFERRED_SIGNALS) & set(signal.sigpending()):
        info = signal.sigtimedwait(_DEFERRED_SIGNALS, 0)
        if info is None:
            break
        if first is None:
            first = int(info.si_signo)
    return first


class _VerdictStale(Exception):
    """A signal was recorded after the verdict about to be committed was computed."""


class _CommitGuard:
    """Context manager around the report commit (``os.replace`` + directory ``fsync`` in :func:`write_private`).

    Entry blocks SIGTERM/SIGINT; :meth:`precommit` -- called by :func:`write_private` IMMEDIATELY before
    ``os.replace`` -- re-checks ``still_valid()`` (the latch has not moved since the verdict was computed) AND the
    kernel's pending set (``sigpending``): a signal queued while blocked is drained (``sigtimedwait``), recorded via
    ``record`` and aborts the commit with :class:`_VerdictStale` (destination untouched; the caller recomputes a
    non-PASS verdict). Only after ``os.replace`` + directory ``fsync`` succeeded does ``on_commit`` switch the latch
    to absorbing; signals queued during/after the rename are drained as late BEFORE the mask is restored."""

    def __init__(self, still_valid: Callable[[], bool], on_commit: Callable[[], None] | None = None,
                 record: Callable[[int], None] | None = None) -> None:
        self.still_valid = still_valid
        self.on_commit = on_commit
        self.record = record
        self._prev: Any = None

    def _check(self) -> None:
        if not self.still_valid():
            raise _VerdictStale()
        if self._prev is not None:
            sig = _drain_pending_signal()
            if sig is not None:
                if self.record is not None:
                    self.record(sig)
                raise _VerdictStale()

    def __enter__(self) -> "_CommitGuard":
        self._prev = _block_signals()
        try:
            self._check()
        except BaseException:
            _restore_signals(self._prev)
            raise
        return self

    def precommit(self) -> None:
        self._check()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        try:
            if exc_type is None:
                if self.on_commit is not None:
                    self.on_commit()
                if self._prev is not None:
                    late = _drain_pending_signal()
                    if late is not None and self.record is not None:
                        self.record(late)
        finally:
            _restore_signals(self._prev)
        return False


def run(argv: list[str] | None = None) -> tuple[int, dict]:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.fake_runtime and not args.bin_dir:
        ap.error("--fake-runtime needs --bin-dir")
    try:
        langs = parse_langs(args.langs)
        overrides = parse_driver_overrides(args.driver_cmd)
        versions = load_versions()
    except (ValueError, HarnessError) as e:
        ap.error(str(e))
    run_id = secrets.token_hex(4)
    own_work = args.work_dir is None
    work_parent_pin: PinnedDir | None = None
    work_pin: PinnedDir | None = None
    pins: list[PinnedDir] = []
    try:
        if own_work:
            # An automatically created work directory is created (mkdirat) and pinned by fd from birth, so its final
            # removal (finish) goes through the pinned fds and can never hit a replacement planted at its pathname.
            parent = Path(tempfile.gettempdir()).resolve()
            pfd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
            pst = os.fstat(pfd)
            work_parent_pin = PinnedDir(parent, parent.name, pfd, pst.st_dev, pst.st_ino, fd_mount_id(pfd))
            pins.append(work_parent_pin)
            work_pin = make_pinned_dir(work_parent_pin.fd, "rk-polyglot-", parent)
            pins.append(work_pin)
            work = work_pin.path
            work_fd = work_pin.fd
        else:
            work = Path(args.work_dir).resolve()
            work.mkdir(parents=True, exist_ok=True)
            work_fd = os.open(work, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
        # Never chmod caller's --work-dir; create a private 0700 per-run child directory (mkdirat, exclusive) and pin
        # it -- and the secrets directory inside it -- by fd for the whole run (see PinnedDir).
        try:
            run_pin = make_pinned_dir(work_fd, f"run-{run_id}-", work)
        finally:
            if not own_work:
                os.close(work_fd)
        pins.append(run_pin)
        sec_pin = make_pinned_dir(run_pin.fd, "secrets-", run_pin.path)
        pins.append(sec_pin)
        run_dir, secrets_dir = run_pin.base, sec_pin.base
        # Every driver subprocess gets TMPDIR/TMP/TEMP (and java.io.tmpdir) here: SDK temp credential files live
        # inside the private run directory and are removed with secrets_dir, never left in the ambient TMPDIR.
        driver_tmp = make_private_tmp(secrets_dir)
    except BaseException:
        for pin in reversed(pins):
            with contextlib.suppress(OSError):
                pin.close()
        raise
    report_out = args.report_out or run_dir / "report.json"
    report_shown = args.report_out or run_pin.path / "report.json"
    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA, "node": NODE_ID, "run_id": run_id, "started_at": utcnow(),
        "requested_langs": langs, "required_steps": list(REQUIRED_STEPS),
        "pins": {lang: versions["languages"][lang]["version"] for lang in LANGS},
        "allow_control": bool(args.allow_control),
        "skip_pod_io": bool(args.skip_pod_io), "pod_image": args.pod_image,
        "driver_overrides": sorted(overrides), "target": {}, "preflight": {}, "languages": {},
        "pending_ledger": [], "cleanup": {}, "errors": [], "work_dir": str(run_pin.path),
    }
    server: BootedServer | None = None
    kube: KubeHTTP | None = None
    ledger = NamespaceLedger(nonce=secrets.token_hex(16))
    secret_values: list[str] = []
    created_sas: list[tuple[str, str, str]] = []
    active_procs: list[subprocess.Popen] = []
    interrupted_signal: int | None = None

    global _ACTIVE_LATCH
    in_main_thread = threading.current_thread() is threading.main_thread()
    prev_sigterm = signal.getsignal(signal.SIGTERM) if in_main_thread else None
    prev_sigint = signal.getsignal(signal.SIGINT) if in_main_thread else None
    prev_sigchld = None
    prev_latch = _ACTIVE_LATCH
    _on_signal = _SignalLatch()

    try:
        if in_main_thread:
            # Before ANY child is spawned: children must stay zombies until this harness reaps them (P1-7).
            prev_sigchld = reset_sigchld()
            signal.signal(signal.SIGTERM, _on_signal)
            signal.signal(signal.SIGINT, _on_signal)
            _ACTIVE_LATCH = _on_signal
        try:
            try:
                if args.bin_dir:
                    server = BootedServer(args.bin_dir, run_dir, args.fake_runtime, args.server_arg, args.ready_timeout,
                                          display_run_dir=run_pin.path, secrets_dir=secrets_dir,
                                          display_secrets_dir=sec_pin.path)
                    report["target"] = {"mode": "boot", "fake_runtime": bool(args.fake_runtime), "server_binary": server.info()}
                    kube = server.start(secrets_dir)
                    kubeconfig = server.kubeconfig
                else:
                    kubeconfig = args.kubeconfig.resolve()
                    report["target"] = {"mode": "kubeconfig", "kubeconfig": str(kubeconfig)}
                auth = resolve_auth(load_kubeconfig(kubeconfig), kubeconfig.parent, args.context)
                report["target"]["context"] = auth.context
                _record_auth_secrets(auth, secret_values)
                if kube is None:
                    kube = KubeHTTP(auth, secrets_dir)
                st, version = kube.request("GET", "/version")
                if st != 200 or not isinstance(version, dict):
                    raise HarnessError(f"GET /version returned HTTP {st}")
                kind = classify_identity(version)
                report["target"].update({"kind": "rustkube" if kind == "rustkube" else "control",
                                         "version": {k: version.get(k) for k in ("gitVersion", "gitCommit", "compiler", "platform")}})
                if kind != "rustkube" and not args.allow_control:
                    report["refused"] = (f"target is not RustKube (gitCommit={version.get('gitCommit')!r}, compiler={version.get('compiler')!r}); "
                                         "pass --allow-control to run the control suite")
                    kube = None  # never touch a refused target
                else:
                    identity = {"gitCommit": version.get("gitCommit"), "compiler": version.get("compiler")}
                    driver_kubeconfig = write_private(secrets_dir / "target.kubeconfig", render_pinned_kubeconfig(auth))

                    st, nodes = kube.request("GET", "/api/v1/nodes")
                    report["preflight"]["ready_nodes"] = count_ready_nodes(nodes) if st == 200 else 0

                    rbac, restricted_path, token = preflight_rbac(kube, auth, run_id, secrets_dir, secrets_dir, ledger)
                    if rbac.get("service_account_uid"):
                        created_sas.append((rbac["namespace"], RBAC_SA, rbac["service_account_uid"]))
                    if token:
                        secret_values.append(token)
                    report["preflight"]["rbac"] = rbac

                    env = driver_env(driver_tmp, ledger.nonce)
                    args.cache_dir.mkdir(parents=True, exist_ok=True)
                    logs_dir = run_dir / "logs"
                    logs_dir.mkdir(mode=0o700, exist_ok=True)
                    for lang in langs:
                        lang_ns = lang_namespace(lang, run_id)
                        g_st, _ = kube.request("GET", f"/api/v1/namespaces/{quote(lang_ns)}")
                        if g_st != 404:
                            # Pre-existing (or unverifiable) namespace: never let a driver adopt it, never delete it.
                            ledger.record_foreign(lang_ns)
                            report["languages"][lang] = {
                                "namespace": lang_ns, "status": "fail", "steps": [],
                                "reasons": [f"namespace {lang_ns} already exists (GET HTTP {g_st}) before the driver ran; "
                                            "refusing to run against or delete a namespace this run did not create"]}
                            continue
                        # Registered BEFORE the driver starts: whatever happens to the driver (timeout, kill, crash
                        # right after its POST), cleanup can prove ownership via the nonce label the driver sets.
                        ledger.uncertain[lang_ns] = ledger.nonce
                        try:
                            lang_rep = run_language(lang, args, versions, overrides, run_id, identity, driver_kubeconfig,
                                                    restricted_path, run_dir, env, secret_values, active_procs, ledger,
                                                    teardown_errors=report["errors"], pass_fds=(run_pin.fd, sec_pin.fd),
                                                    display_run_dir=run_pin.path, kube=kube)
                        except (_SignalInterrupt, KeyboardInterrupt):
                            raise
                        except Exception as e:  # malformed driver output must fail the language, not skip teardown
                            lang_rep = {"namespace": lang_ns, "status": "fail", "steps": [],
                                        "reasons": [redact(f"internal error handling {lang} driver result: "
                                                           f"{type(e).__name__}: {e}", secret_values)]}
                        report["languages"][lang] = lang_rep
                        report["pending_ledger"] += lang_rep.pop("_ledger", [])
            finally:
                # From here on a SIGTERM/SIGINT is recorded (``_on_signal.pending``), never raised and never ignored.
                _on_signal.raising = False
        except _SignalInterrupt as sig_exc:
            interrupted_signal = sig_exc.signum
            report["errors"].append(f"interrupted by signal {sig_exc.signum}")
        except KeyboardInterrupt:
            interrupted_signal = signal.SIGINT
            report["errors"].append("interrupted by SIGINT")
        except HarnessError as e:
            report["errors"].append(redact(str(e), secret_values))
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            report["errors"].append(redact(f"{type(e).__name__}: {e}", secret_values))
        except Exception as e:  # any harness bug: still clean the cluster and publish a FAIL report
            report["errors"].append(redact(f"internal error: {type(e).__name__}: {e}", secret_values))

        return finish(report, report_out, args, work, run_pin, sec_pin, own_work, server, kube,
                      secret_values, ledger, created_sas, active_procs, interrupted_signal,
                      pending_signal=lambda: _on_signal.pending, latch=_on_signal, report_shown=report_shown,
                      work_parent_pin=work_parent_pin, work_pin=work_pin)
    finally:
        # Last-resort finalizers. Each one is independently protected: a failing (or repeatedly failing) process or
        # server stop can never skip the credential removal, the fd closes or the signal-handler restoration, nor
        # override the value finish() returned.
        def final(what: str, fn: Callable[[], Any]) -> None:
            try:
                fn()
            except BaseException as e:  # noqa: BLE001 - every remaining finalizer must still run
                with contextlib.suppress(Exception):
                    print(redact(f"[{NODE_ID}] finalizer {what} failed: {type(e).__name__}: {e}", secret_values),
                          file=sys.stderr)

        for p in list(active_procs):
            final(f"process group {p.pid} stop", lambda p=p: stop_process_group(p, grace=1.0))
        if server is not None:
            final("server stop", server.stop)  # idempotent: a no-op once finish() stopped and reaped it
        # last resort only; finish() already proved removal or reported FAIL
        final("credential removal", lambda: remove_pinned_dir(run_pin, sec_pin))
        for pin in reversed(pins):
            final(f"close {pin.path}", pin.close)
        if in_main_thread:
            if prev_sigterm is not None:
                final("SIGTERM handler restore", lambda: signal.signal(signal.SIGTERM, prev_sigterm))
            if prev_sigint is not None:
                final("SIGINT handler restore", lambda: signal.signal(signal.SIGINT, prev_sigint))
            if prev_sigchld is not None:
                final("SIGCHLD handler restore", lambda: signal.signal(signal.SIGCHLD, prev_sigchld))
            _ACTIVE_LATCH = prev_latch


def _owned_ns_uid_from_result(result: Any, namespace: str) -> str | None:
    """UID a driver's passing ``namespace_create`` step reports for its OWN namespace -- only when the driver
    states positive creation evidence: HTTP ``201 Created`` AND a returned object carrying this run's nonce label."""
    steps = result.get("steps") if isinstance(result, dict) else None
    for s in steps if isinstance(steps, list) else []:
        if isinstance(s, dict) and s.get("name") == "namespace_create" and s.get("status") == "pass":
            ev = _ev(s)
            uid = ev.get("uid")
            if (ev.get("namespace") == namespace and _valid_uid(uid) and type(ev.get("http_status")) is int
                    and ev.get("http_status") == 201 and ev.get("nonce_label_verified") is True):
                return uid
    return None


def _record_reported_uid(ledger: NamespaceLedger | None, namespace: str, result: Any) -> str | None:
    """Bind the UID a driver reports for its own ``201 Created`` namespace into ``ledger.reported`` (kept EVEN WHEN
    live ownership verification later fails); returns it, or None when nothing was recorded. The caller runs this
    inside the same signal-deferred section that reads the driver result, so cleanup never sees that namespace
    without its original UID (and so never adopts a same-name, same-label replacement by nonce)."""
    uid = _owned_ns_uid_from_result(result, namespace)
    if not uid or ledger is None or namespace in ledger.foreign:
        return None
    ledger.reported.setdefault(namespace, uid)
    return uid


def recover_driver_result(run_dir: Path, lang: str, namespace: str, ledger: NamespaceLedger | None,
                          secret_values: list[str],
                          sanitization_problems: list[str] | None = None) -> tuple[str | None, str]:
    """Teardown recovery of a driver result that :func:`run_language` may never have read (e.g. a SIGTERM/SIGINT
    handled at entry to its signal-deferred section, after the driver wrote its result and exited): parse and bind
    its validated creation UID into ``ledger.reported`` BEFORE rewriting the redacted file in place (so even an
    ``ENOSPC`` rewrite failure preserves both the UID binding and the sanitization error) -- all in the SAME
    signal-deferred section. :func:`finish` runs this for every language BEFORE namespace cleanup, so an
    ``uncertain`` entry can never adopt (and delete) a same-name replacement carrying the original labels.
    Returns ``(recorded UID or None, sanitization error text)``."""
    recorded: list[str | None] = [None]

    def _bind(res: Any) -> None:
        recorded[0] = _record_reported_uid(ledger, namespace, res)

    with _signals_deferred():
        result, err = sanitize_driver_artifacts(run_dir, lang, None, secret_values, on_parsed=_bind,
                                                sanitization_problems=sanitization_problems)
        uid = recorded[0] or _record_reported_uid(ledger, namespace, result)
    return uid, err


def verify_nonce_owned(kube: Any, name: str, uid: str, nonce: str, run_id: str) -> bool:
    """Orchestrator-side proof that the LIVE namespace ``name`` is this run's: a ``200`` whose object has exactly
    ``uid`` and carries this run's secret nonce label and run label. A driver's claim alone never promotes a UID to
    ``created`` (a driver may have been handed an existing namespace by a ``200``)."""
    if kube is None or not nonce or not _valid_uid(uid):
        return False
    st, body = kube.request("GET", f"/api/v1/namespaces/{quote(name)}")
    meta = _meta_of(body)
    if st != 200 or meta is None:
        return False
    labels = _labels_of(meta)
    return meta.get("uid") == uid and labels.get(NONCE_LABEL) == nonce and labels.get(RUN_LABEL) == run_id


def sanitize_driver_artifacts(run_dir: Path, lang: str, log: Path | None, secret_values: list[str],
                              on_parsed: Callable[[Any], None] | None = None,
                              sanitization_problems: list[str] | None = None) -> tuple[Any, str]:
    """Leave no raw driver output on disk: scrub the driver log, unlink every stray ``result-<lang>.json.*.tmp``
    (a driver killed mid-write) and redact the result file in place -- or unlink it when it is rejected (invalid
    UTF-8/JSON, ...). Every step runs independently. Returns ``(redacted result or None, error text)``; a missing
    result is reported as an error, not raised, and is excluded from ``sanitization_problems`` so a missing result
    never masks a real log-redaction or stray-file cleanup error."""
    problems: list[str] = []
    if log is not None and log.is_file() and not log.is_symlink():
        try:
            redact_file_in_place(log, secret_values)
        except (OSError, HarnessError) as e:
            problems.append(f"log redaction failed: {type(e).__name__}: {e}")
    for stray in sorted(run_dir.glob(f"result-{lang}.json.*.tmp")):
        try:
            os.unlink(stray)
        except FileNotFoundError:
            pass
        except OSError as e:
            problems.append(f"stray result temp file {stray.name} could not be removed: {type(e).__name__}: {e}")
    result: Any = None
    missing_result: str | None = None
    try:
        result = redact_json_file_in_place(run_dir / f"result-{lang}.json", secret_values, on_parsed=on_parsed)
    except FileNotFoundError as e:
        missing_result = f"{type(e).__name__}: {e}"
    except Exception as e:  # noqa: BLE001 - unreadable/rejected result: already unlinked by redact_json_file_in_place
        problems.insert(0, f"{type(e).__name__}: {e}")
    if sanitization_problems is not None and problems:
        sanitization_problems.append(redact("; ".join(problems), secret_values))
    all_problems = ([missing_result] if missing_result is not None else []) + problems
    return result, redact("; ".join(all_problems), secret_values)


def run_language(lang: str, args: argparse.Namespace, versions: dict, overrides: dict[str, list[str]], run_id: str,
                 identity: dict, kubeconfig: Path, restricted: Path | None, run_dir: Path, env: dict[str, str],
                 secret_values: list[str], active_procs: list[subprocess.Popen] | None = None,
                 ledger: NamespaceLedger | None = None, teardown_errors: list[str] | None = None,
                 pass_fds: tuple[int, ...] = (), display_run_dir: Path | None = None, kube: Any = None) -> dict:
    """Prepare + run one language driver and evaluate its result. Whatever ends the driver run -- also a
    SIGTERM/SIGINT unwinding out of :func:`_run_logged` -- an unconditional ``finally`` (with signals latched, not
    raised) scrubs the log, removes stray result temp files and redacts the result file (or unlinks it when it is
    rejected), so no raw driver output stays on disk. A driver-reported namespace UID is promoted to ``created``
    only on the driver's 201 + nonce evidence AND a live GET showing that UID with this run's nonce label."""
    pin = versions["languages"][lang]
    out: dict[str, Any] = {"client_library": pin["package"], "pinned_version": pin["version"], "namespace": lang_namespace(lang, run_id)}
    log = run_dir / "logs" / f"{lang}.log"
    out["log"] = str(Path(display_run_dir or run_dir) / "logs" / f"{lang}.log")
    t0 = time.monotonic()
    if lang in overrides:
        prefix = overrides[lang]
        out["driver_override"] = True
    else:
        ok, info, why = detect_toolchain(lang, pin.get("toolchain") or {})
        out["toolchain"] = info
        if not ok:
            out.update(status="skipped", reasons=[why], steps=[])
            out["_ledger"] = [{"lang": lang, "step": "*", "status": "skipped", "http_status": None, "detail": why}]
            return out
        try:
            prefix = prepare_driver(lang, args.cache_dir, log, args.prepare_timeout, env, active_procs, teardown_errors)
        except (HarnessError, OSError) as e:
            out.update(status="fail", reasons=[redact(f"prepare: {e}", secret_values)], steps=[])
            return out
    result_path = run_dir / f"result-{lang}.json"
    result_path.unlink(missing_ok=True)
    argv = prefix + ["--kubeconfig", str(kubeconfig), "--restricted-kubeconfig", str(restricted or ""),
                     "--namespace", out["namespace"], "--run-id", run_id, "--result-out", str(result_path),
                     "--pod-image", args.pod_image, "--expect-client-version", pin["version"]]
    if args.skip_pod_io:
        argv.append("--skip-pod-io")
    result: Any = None
    rc: int | None = None
    created_uid: str | None = None
    try:
        rc = _run_logged(argv, HERE, log, args.driver_timeout, env, active_procs, teardown_errors, pass_fds)
    finally:
        recorded_uid: list[str | None] = [None]
        san_errs: list[str] = []

        def _bind_lang(res: Any) -> None:
            recorded_uid[0] = _record_reported_uid(ledger, out["namespace"], res)

        with _signals_deferred():
            result, result_error = sanitize_driver_artifacts(run_dir, lang, log, secret_values, on_parsed=_bind_lang,
                                                             sanitization_problems=san_errs)
            # Bound to the ledger BEFORE the latched signal is re-raised: a SIGTERM/SIGINT arriving between reading
            # the result and this line can never leave the original creation UID unrecorded for cleanup.
            created_uid = recorded_uid[0] or _record_reported_uid(ledger, out["namespace"], result)
            if san_errs and teardown_errors is not None:
                teardown_errors.append(f"driver result {lang} sanitized: {'; '.join(san_errs)}")
    out["rc"] = rc
    out["elapsed_s"] = round(time.monotonic() - t0, 2)
    out["status"], out["reasons"], out["steps"] = "fail", ["driver result not evaluated"], []
    if result_error:
        out["result_error"] = result_error
    # Namespace ownership is settled BEFORE validating/summarizing, so cleanup knows it whatever happens next.
    if created_uid and ledger is not None:
        try:
            owned = verify_nonce_owned(kube, out["namespace"], created_uid, ledger.nonce, run_id)
        except Exception:  # noqa: BLE001 - unverifiable: the namespace simply stays uncertain (nonce-gated cleanup)
            owned = False
        if owned:
            ledger.record_created(out["namespace"], created_uid)
        else:
            out["ownership_note"] = ("driver-reported namespace UID not promoted to created: the live namespace does "
                                     "not show that UID with this run's nonce label (stays uncertain)")
    if isinstance(result, dict):
        out["client_version"] = result.get("client_version")
        out["runtime"] = result.get("runtime")
        out["steps"] = result.get("steps") if isinstance(result.get("steps"), list) else []
    ctx = LangContext(lang, out["namespace"], run_id, pin["version"], identity, bool(args.skip_pod_io))
    problems = validate_result(result, ctx) if result is not None else ["driver wrote no readable result"]
    status, reasons = summarize_language(rc, result, problems)
    out.update(status=status, reasons=[redact(r, secret_values) for r in reasons])
    try:
        out["log_tail"] = redact(log.read_text(errors="replace")[-4000:], secret_values)
    except OSError:
        out["log_tail"] = ""
    out["_ledger"] = ledger_entries(lang, result)
    return out


def retract_report(parent_fd: int, report_out: Path, committed_ids: list[tuple[int, int]],
                   stub_ids: list[tuple[int, int]], stub_error: str) -> dict:
    """Verified last-resort retraction, used when neither the full report nor its FAIL stub could be committed
    durably. Works through ``parent_fd`` (pinned on the report directory before publication began) and acts only on
    an entry THIS run renamed into place, identified by ``(st_dev, st_ino)``:

    * our FAIL stub (renamed, durability unconfirmed): kept, parent re-``fsync``ed (``kept-fail-stub``);
    * our full report (possibly ``PASS``): unlinked -- errors are never suppressed -- and the parent ``fsync``ed
      (``unlinked``);
    * no entry: the parent ``fsync``ed (``absent``);
    * anything else (a file this run never wrote, e.g. a previous run's ``PASS``, a symlink, a swapped directory) is
      never touched: ``retracted`` stays False and the failure is explicit (``foreign-left``).

    Returns ``{committed, retracted, durable, action, error, stub_error}``; any unlink/fsync failure lands in
    ``error`` (``durable`` False), and the caller turns an incomplete recovery into a non-zero exit."""
    rec: dict[str, Any] = {"committed": bool(committed_ids or stub_ids), "retracted": False, "durable": False,
                           "action": None, "error": None, "stub_error": stub_error}
    errors: list[str] = []
    if parent_fd < 0:
        rec["error"] = f"report directory {Path(report_out).parent} could not be pinned; nothing verified or retracted"
        return rec
    name = Path(report_out).name
    try:
        try:
            pst = os.stat(Path(report_out).parent)
            fst = os.fstat(parent_fd)
            if (pst.st_dev, pst.st_ino) != (fst.st_dev, fst.st_ino):
                errors.append(f"report directory {Path(report_out).parent} was replaced during publication")
        except OSError as e:
            errors.append(f"report directory {Path(report_out).parent} no longer reachable: {type(e).__name__}: {e}")
        try:
            st: os.stat_result | None = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        if st is None:
            rec.update(action="absent", retracted=True)
        elif stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) in stub_ids:
            rec.update(action="kept-fail-stub", retracted=True)
        elif stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) in committed_ids:
            os.unlink(name, dir_fd=parent_fd)
            rec.update(action="unlinked", retracted=True)
        else:
            rec["action"] = "foreign-left"
            errors.append(f"{report_out} holds an entry this run did not write (possibly an earlier PASS); left untouched")
        if rec["retracted"]:
            os.fsync(parent_fd)
            rec["durable"] = True
    except OSError as e:
        errors.append(f"{type(e).__name__}: {e}")
    rec["error"] = "; ".join(errors) or None
    return rec


def _fail_stub(report: dict, why: str) -> dict:
    """Minimal FAIL report published when the full report could not be committed."""
    return {"schema": REPORT_SCHEMA, "node": NODE_ID, "run_id": report.get("run_id"), "verdict": "FAIL",
            "verdict_reasons": [why], "counts_for_gate": False, "gate_blockers": ["report publication failed"],
            "publication_failed": True, "finished_at": utcnow()}


def finish(report: dict, report_out: Path, args: argparse.Namespace, work: Path, run_pin: PinnedDir, sec_pin: PinnedDir,
           own_work: bool, server: BootedServer | None, kube: KubeHTTP | None, secret_values: list[str],
           ledger: NamespaceLedger, created_sas: list[tuple[str, str, str]],
           active_procs: list[subprocess.Popen], interrupted_signal: int | None,
           pending_signal: Callable[[], int | None] | None = None, latch: _SignalLatch | None = None,
           report_shown: Path | None = None, work_parent_pin: PinnedDir | None = None,
           work_pin: PinnedDir | None = None) -> tuple[int, dict]:
    """Ordered teardown, then the one atomic publication. Every teardown step is guarded: an unexpected exception
    becomes a recorded error (FAIL), never an abort that skips credential removal or leaves a stale report behind.

    1. stop driver process groups; 2. clean cluster resources this run provably created; 3. stop the booted server
    and scrub logs; 4. check the run directory is still where it was created; 5. remove local credentials through
    the pinned fds (``PASS`` requires that proof); 6. compute the verdict and commit the report with SIGTERM/SIGINT
    deferred (:class:`_CommitGuard`): any signal recorded -- or queued in the kernel -- up to the rename yields FAIL +
    ``interrupted`` + exit ``128 + signum``. A commit that fails (incl. the directory ``fsync``) is replaced by a FAIL
    stub; if even that fails, :func:`retract_report` removes the file THIS run put there (identity-checked through the
    pinned parent fd, unlink errors surfaced, parent ``fsync``ed) and ``publication_recovery`` records the outcome.
    An automatically created work directory is finally removed through its pinned fds (never by pathname)."""
    run_dir = run_pin.base
    shown = report_shown or report_out

    def guarded(what: str, fn: Callable[[], None]) -> None:
        try:
            fn()
        except Exception as e:  # noqa: BLE001 - any teardown bug must still end in a published FAIL report
            report["errors"].append(redact(f"{what} failed: {type(e).__name__}: {e}", secret_values))

    # 1. Stop any remaining active driver process groups FIRST before cleaning cluster resources.
    def stop_drivers() -> None:
        for p in list(active_procs):
            _, gone = stop_process_group(p, grace=2.0)
            if gone:
                active_procs.remove(p)
            elif getattr(p, _LEADER_LOST_ATTR, False):
                report["errors"].append(f"leader_lost: driver process group {p.pid} lost its leader to a reap outside "
                                        "the harness; its PGID was never signalled (teardown failed)")
            else:
                report["errors"].append(f"driver process group {p.pid} survived SIGTERM+SIGKILL teardown")
    guarded("driver teardown", stop_drivers)

    # 1b. No raw driver output may outlive teardown: whatever interrupted a driver run, every result file is redacted
    #     in place (or unlinked when rejected) and every stray result temp file removed. A validated creation UID it
    #     reports is bound into ``ledger.reported`` here, BEFORE namespace cleanup (a signal may have unwound
    #     run_language before it read that result). Each language is guarded on its own: one failure never skips
    #     another language's recovery.
    def recover_result(lang: str) -> None:
        if (run_dir / f"result-{lang}.json").exists() or any(run_dir.glob(f"result-{lang}.json.*.tmp")):
            san_errs: list[str] = []
            recover_driver_result(run_dir, lang, lang_namespace(lang, report["run_id"]), ledger, secret_values,
                                  sanitization_problems=san_errs)
            if san_errs:
                report["errors"].append(f"driver result {lang} sanitized at teardown: {'; '.join(san_errs)}")
    for lang in report.get("requested_langs") or []:
        guarded(f"driver result {lang} recovery", lambda lang=lang: recover_result(lang))

    # 2. Clean cluster resources this run provably created.
    try:
        report["namespace_ownership"] = {"created": sorted(ledger.created), "uncertain": sorted(ledger.uncertain),
                                         "foreign": sorted(ledger.foreign), "driver_reported": sorted(ledger.reported)}
        if kube is not None and not report.get("refused"):
            report["cleanup"] = cleanup_namespaces(
                kube, report["run_id"], ledger.created, created_sas, delete_timeout=args.cleanup_timeout,
                uncertain=ledger.uncertain, foreign=ledger.foreign, reported=ledger.reported,
            )
        elif not report.get("refused"):
            report["cleanup"] = {"ok": False, "errors": ["no API connection for cleanup"]}
        else:
            report["cleanup"] = {"ok": True, "skipped": "target refused; nothing was created"}
    except Exception as e:  # transport errors, malformed API responses and harness bugs alike fail cleanup
        report["cleanup"] = {"ok": False, "errors": [redact(f"{type(e).__name__}: {e}", secret_values)]}

    # 3. Always stop the booted server's process group; scrub every log that might still hold a secret.
    def stop_server() -> None:
        if server is None:
            return
        report["target"]["server_exit"] = server.stop()
        if not server.group_gone:
            report["errors"].append("server process group survived SIGTERM+SIGKILL teardown")
    guarded("server teardown", stop_server)

    def scrub_logs() -> None:
        paths = [server.log_path] if server is not None else []
        logs_dir = run_dir / "logs"
        if logs_dir.is_dir():
            paths += sorted(logs_dir.iterdir())
        for lp in paths:
            if lp.is_file() and not lp.is_symlink():
                redact_file_in_place(lp, secret_values)
    guarded("log redaction", scrub_logs)

    # 4. Everything went through the pinned run directory; a pathname that no longer leads to it means someone moved
    #    or replaced it under --work-dir during the run.
    def check_run_dir() -> None:
        try:
            st = os.stat(run_pin.path, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        if st is None or not run_pin.is_at(st):
            report["errors"].append(f"private run directory {run_pin.path} was moved or replaced during the run "
                                    "(all files and the credential removal used the pinned original)")
    guarded("run directory check", check_run_dir)

    # 5. Remove private local credentials/kubeconfigs/driver temp BEFORE the verdict: PASS needs the proof.
    try:
        remove_pinned_dir(run_pin, sec_pin)
        report["secrets_dir_removal"] = {"removed": True}
    except Exception as e:  # noqa: BLE001 - recorded; compute_verdict refuses PASS without confirmed removal
        report["secrets_dir_removal"] = {"removed": False, "error": redact(f"{type(e).__name__}: {e}", secret_values)}

    drained: list[int] = []  # kernel-queued signals drained by the commit guard when no latch records them

    def interruption() -> int | None:
        if interrupted_signal is not None:
            return interrupted_signal
        cur = pending_signal() if pending_signal is not None else None
        return cur if cur is not None else (drained[0] if drained else None)

    def on_commit() -> None:
        if latch is not None:
            latch.absorbing = True

    def record_signal(signum: int) -> None:
        if latch is not None:
            latch.record(signum)
        elif not committed_ids:
            drained.append(signum)

    committed_ids: list[tuple[int, int]] = []
    report_dir_fd = -1  # pinned BEFORE publication; the last-resort retraction acts only through it
    try:
        Path(report_out).parent.mkdir(parents=True, exist_ok=True)
        report_dir_fd = os.open(Path(report_out).parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                                | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        report_dir_fd = -1

    # 6. Verdict + atomic publication. The latch is re-checked with signals blocked right before os.replace.
    sig: int | None = None
    published: dict | None = None
    failure: BaseException | None = None
    for _ in range(3):
        cur = interruption()
        if cur is not None and sig is None:
            sig = cur
            report["interrupted"] = {"signal": cur, "during": "run" if interrupted_signal is not None else "teardown"}
            if interrupted_signal is None:
                report["errors"].append(f"interrupted by signal {cur} during teardown")
        verdict, reasons, counts, blockers = compute_verdict(report)
        report.update(verdict=verdict, verdict_reasons=reasons, counts_for_gate=counts,
                      gate_blockers=blockers, finished_at=utcnow())
        try:
            payload = dumps_redacted_json(report, secret_values)
            parsed = json.loads(payload)
            write_private(report_out, payload + "\n",
                          commit_guard=_CommitGuard(lambda expect=sig: interruption() == expect, on_commit, record_signal),
                          on_replaced=committed_ids.append)
        except _VerdictStale:
            continue
        except Exception as e:  # noqa: BLE001 - handled below: FAIL stub or no report, never a stale PASS
            failure = e
        else:
            published = parsed
        break
    else:
        failure = HarnessError("signal latch kept changing during publication")

    if published is None:
        late = interruption()
        if sig is None and late is not None:
            sig = late
        stub = _fail_stub(report, redact(f"report publication failed: {type(failure).__name__}: {failure}", secret_values))
        if sig is not None:
            stub["interrupted"] = {"signal": sig, "during": "run" if interrupted_signal is not None else "teardown"}
        stub_ids: list[tuple[int, int]] = []
        try:
            write_private(report_out, json.dumps(stub, indent=2, sort_keys=True) + "\n", on_replaced=stub_ids.append)
        except Exception as e:  # noqa: BLE001 - verified retraction below: no report beats a stale or unconfirmed PASS
            recovery = retract_report(report_dir_fd, report_out, committed_ids, stub_ids, f"{type(e).__name__}: {e}")
            stub["publication_recovery"] = recovery
            if recovery.get("error") or not recovery.get("retracted") or not recovery.get("durable"):
                stub["verdict_reasons"].append(redact(f"publication recovery incomplete: {recovery}", secret_values))
        published = stub
    on_commit()
    if report_dir_fd >= 0:
        with contextlib.suppress(OSError):
            os.close(report_dir_fd)

    verdict = published["verdict"]
    counts = published["counts_for_gate"]
    if (own_work and not args.keep_work_dir and args.report_out is not None and verdict == "PASS" and sig is None
            and work_parent_pin is not None and work_pin is not None):
        try:
            remove_pinned_dir(work_parent_pin, work_pin)
            published["work_dir_removal"] = {"removed": True}
        except Exception as e:  # noqa: BLE001 - surfaced; the swapped-in entry is never touched
            published["work_dir_removal"] = {"removed": False, "error": redact(f"{type(e).__name__}: {e}", secret_values)}
            print(redact(f"[{NODE_ID}] work directory {work} not removed: {type(e).__name__}: {e}", secret_values),
                  file=sys.stderr)
    code = (128 + sig) if sig is not None else EXIT[verdict]
    if sig is None and verdict == "PASS" and args.require_gate and not counts:
        code = EXIT_NOT_GATE
    print(redact(f"[{NODE_ID}] verdict={verdict} counts_for_gate={str(counts).lower()} report={shown}", secret_values),
          file=sys.stderr)
    for r in published["verdict_reasons"][:20]:
        print(f"  - {r}", file=sys.stderr)
    for b in published["gate_blockers"] if verdict == "PASS" and not counts else []:
        print(f"  gate blocker: {b}", file=sys.stderr)
    rec = published.get("publication_recovery")
    if isinstance(rec, dict):
        print(redact(f"[{NODE_ID}] publication recovery: committed={rec.get('committed')} retracted={rec.get('retracted')} "
                     f"durable={rec.get('durable')} action={rec.get('action')} error={rec.get('error')}", secret_values),
              file=sys.stderr)
        if code == 0:
            code = EXIT["FAIL"]
    return code, published


def main(argv: list[str] | None = None) -> int:
    try:
        return run(argv)[0]
    except HarnessError as e:
        print(f"[{NODE_ID}] error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
