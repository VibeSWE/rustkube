#!/usr/bin/env python3
"""Shared driver: the SHIPPED release `rustkube-server-single` binary under
unmodified pinned `kubectl` (v1.36 / v1.37 / v1.38 from
`tools/kubectl-skew-harness/versions.json`).

Used by the release stages of the Phase-1 gates

  * `test-kubectl-logs`               (tools/kubectl-logs/logs_release.py)
  * `test-kubectl-exec-attach-cp`     (tools/kubectl-exec-attach-cp/exec_release.py)
  * `test-kubectl-port-forward-proxy` (tools/kubectl-port-forward-proxy/pf_release.py)

which previously only ran against the `rk-apiserver --example
client_go_harness` test server. Here the server under test is exactly the
binary that ships:

    <bin-dir>/rustkube-server-single server --single-node --data-dir <run>/data \
        --bind-addr 127.0.0.1:<port> --advertise-host 127.0.0.1 \
        --metrics-bind-addr 127.0.0.1:<port> --node-name <node> --node-ip <ip> \
        --wal-fdatasync --allow-volatile-wal  <mode flags>

`--node-ip` is `127.0.0.1` for --fake-runtime, but for --node-local it is the
node's real, routable, non-loopback IPv4 address (`--node-ip`, default: the
source address of this host's default route; `detect_node_ipv4`). The kubelet
serves exec/attach/logs/port-forward and `nodes/<node>/proxy` on that address,
and the API server's node-proxy SSRF guard (rightly, as upstream) refuses a
loopback node address with `400 address not allowed` -- so the gate drives the
shipped, SSRF-safe node proxy exactly as a real node would, never through a
loopback hole.

Modes (exactly one; `--fake-runtime` is the default):

  --fake-runtime  unprivileged pre-flight: `--fake-runtime --no-proxy`. The
                  in-memory runtime has no processes, no filesystem and no pod
                  network, so every requirement that needs them (log rotation,
                  `kubectl cp`, mid-session TTY resize, pods/services proxy, ...)
                  is reported NOT-VERIFIED and the verdict is at best
                  `PREFLIGHT-PASS`, never `PASS`.
  --node-local    the gate: root on a Linux node, `--spawn-runtime` with real
                  containers (static busybox image from a loopback OCI registry,
                  ptp CNI), `--no-proxy` (no nftables / sysctl mutation).

Verdict: `PASS` (the only verdict with `counts_for_gate: true`) needs
--node-local, the FULL pinned kubectl matrix (`REQUIRED_KUBECTL_SLOTS`), and
the suite's complete required-row inventory (`Suite.required_rows`: every row
exactly once, N/A only on explicitly allowlisted rows) passed. The same over a
partial `--kubectl` matrix is `PARTIAL-PASS`; --fake-runtime is at best
`PREFLIGHT-PASS`.

Teardown is part of the verdict (`run_teardown`): the server must exit 0 on
SIGTERM with no surviving member of its process group / session (recorded
while the exited leader is still unreaped, before any corrective kill), and
afterwards no process, mount, cgroup (incl. empty child cgroups) or pod route
the run created may remain, and the pinned run directory must be removed;
any leak FAILS the gate even if every kubectl check passed (removal is proven
on the pinned directory fd, `st_nlink == 0`, never by a path lookup). The
report and the exit code share ONE commit point (`finish_gate`): a signal
before it re-judges the run FAIL / interrupted; after it, signals are absorbed;
a failed directory `fsync` after the rename is a failed publication. Only processes
verified as this run's (dedicated cgroup, unreaped leader's group/session, or
a descendant of the harness, which is a child subreaper) are ever signalled,
via pidfd after re-checking PID + starttime; argv path matches are diagnostic.

Runtime verdicts never rely on Python `assert` (safe under PYTHONOPTIMIZE=1).
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import dataclasses
import datetime as dt
import fcntl
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import pathlib
import re
import secrets
import select
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import termios
import threading
import time
from typing import Any, Callable, Iterable, Sequence

HERE = pathlib.Path(__file__).resolve().parent
TOOLS = HERE.parent
SKEW_DIR = TOOLS / "kubectl-skew-harness"
COREDNS_GATE = TOOLS / "coredns-stock" / "test_coredns_stock.py"

if str(SKEW_DIR) not in sys.path:
    sys.path.insert(0, str(SKEW_DIR))

from skewharness import install as skew_install  # noqa: E402

SERVER_BIN = "rustkube-server-single"
FAKE_BINS: tuple[str, ...] = (SERVER_BIN,)
REAL_BINS: tuple[str, ...] = (SERVER_BIN, "rustkube-anchor", "rustkube-rt", "rustkube-launch")

MODE_FAKE = "fake-runtime"
MODE_REAL = "node-local"

PASS = "PASS"
FAIL = "FAIL"
NOT_VERIFIED = "NOT-VERIFIED"
NOT_APPLICABLE = "N/A"
VERDICT_PASS = "PASS"
VERDICT_PREFLIGHT = "PREFLIGHT-PASS"
# Every row passed, but only part of the pinned kubectl matrix ran (`--kubectl`):
# useful locally, never counted for the gate.
VERDICT_PARTIAL = "PARTIAL-PASS"
VERDICT_FAIL = "FAIL"
# The milestone's kubectl matrix: a `PASS` (the only verdict with
# `counts_for_gate: true`) needs every one of these slots in one run.
REQUIRED_KUBECTL_SLOTS: tuple[str, ...] = ("1.36", "1.37", "1.38")

NODE_NAME = "rk-release-node"
FAKE_IMAGE = "registry.k8s.io/e2e-test-images/busybox:1.36.1-1"
STARTUP_TIMEOUT_S = 120.0
SERVER_TERM_TIMEOUT_S = 60.0
NODE_LOCK_PATH = pathlib.Path("/run/lock/rk-kubectl-release-gates.lock")
RUN_PARENT = pathlib.Path("/run")
CGROUP_ROOT = pathlib.Path("/sys/fs/cgroup")
NODE_DIR_PREFIX = "rkkr-"
POD_CIDR = "10.244.0.0/16"
CNI_SUBNET = "10.244.0.0/24"
IPV4_SYSCTL = pathlib.Path("/proc/sys/net/ipv4")
#: Per-`conf/<name>/` knobs Linux rewrites as a side effect of an
#: `ip_forward` change (`net/ipv4/devinet.c` `inet_forward_change`: sets
#: `all.accept_redirects = !on`, `default.forwarding = on` and every
#: interface's `forwarding = on`), so the gate snapshots and restores them all.
FORWARD_COUPLED_KNOBS = ("forwarding", "accept_redirects")
#: Network devices: turning `ip_forward` on runs `dev_disable_lro` on every one
#: of them (`inet_forward_change`), which no sysctl restore undoes.
SYS_CLASS_NET = pathlib.Path("/sys/class/net")
#: `ethtool -k` feature name of Large Receive Offload.
LRO_FEATURE = "large-receive-offload"
#: `--node-ip` of the unprivileged --fake-runtime pre-flight (no kubelet network).
FAKE_NODE_IP = "127.0.0.1"

# kubectl transport selection (client-go env knobs; both default to WebSocket
# in every pinned kubectl). The WebSocket leg also requires that kubectl did
# NOT fall back to SPDY (see `transport_errors`).
TRANSPORTS: dict[str, dict[str, str]] = {
    "websocket": {"KUBECTL_REMOTE_COMMAND_WEBSOCKETS": "true", "KUBECTL_PORT_FORWARD_WEBSOCKETS": "true"},
    "spdy": {"KUBECTL_REMOTE_COMMAND_WEBSOCKETS": "false", "KUBECTL_PORT_FORWARD_WEBSOCKETS": "false"},
}

# kubectl minors whose client-go no longer honors KUBECTL_REMOTE_COMMAND_WEBSOCKETS=false /
# KUBECTL_PORT_FORWARD_WEBSOCKETS=false: WebSocket is locked on and SPDY is only a fallback
# after a failed WebSocket upgrade. Observed with the pinned v1.38.0-beta.0 against the
# release server on 2026-12-05 (`-v=8` on the SPDY leg: GET + `Sec-Websocket-Protocol`,
# then `RemoteCommand fallback`). `spdy_opt_out_errors` re-verifies this on every run, so
# a stale entry fails the gate.
#
# For these slots the SPDY leg is still REQUIRED (never N/A): it is forced through the
# create-only RBAC fallback, exactly like the client_go_harness gates do. Every streaming
# command of that leg runs as `--as=SPDY_FALLBACK_USER`, a user holding ONLY `create` on
# pods/{exec,attach,portforward} (`spdy_fallback_rbac`): the WebSocket upgrade (`GET`,
# authorized as `get`) is rejected 403, so client-go falls back to SPDY/3.1 (`POST`,
# authorized as `create`), and the real payloads run over that SPDY stream.
SPDY_OPT_OUT_REMOVED = frozenset({"1.38"})
SPDY_FALLBACK_USER = "rk-spdy-fallback"
SPDY_FALLBACK_ROLE = "rk-spdy-fallback"
#: kubectl commands that open an exec/attach/port-forward stream (and so take `--as`
#: on the forced-fallback SPDY leg); everything else runs as the admin.
STREAM_VERBS = frozenset({"exec", "attach", "cp", "port-forward"})

# Busybox applets linked into the real-mode test image.
IMAGE_APPLETS = (
    "sh", "ash", "cat", "echo", "sleep", "httpd", "nc", "tar", "stty", "sha256sum", "dd", "head",
    "tail", "seq", "wc", "rm", "mkdir", "ls", "touch", "true", "false", "hostname", "date", "tr",
    "env", "test", "[", "printf", "wget", "kill", "ps", "mv", "cp", "cmp",
)  # fmt: skip


# ---------------------------------------------------------------------------
# Basics
# ---------------------------------------------------------------------------


class GateError(Exception):
    """A requirement is not met (always-on; never an `assert`)."""


class Interrupted(BaseException):
    """SIGINT / SIGTERM delivered to the harness."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"interrupted by signal {signum}")
        self.signum = signum


def expect(cond: object, msg: object = "requirement not met") -> None:
    if not cond:
        raise GateError(str(msg))


def log(gate: str, msg: str) -> None:
    print(f"==> [{gate}] {msg}", flush=True)


def load_module(name: str, path: pathlib.Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise GateError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def sha256_file(path: pathlib.Path) -> tuple[int, str]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            size += len(chunk)
            h.update(chunk)
    return size, h.hexdigest()


class ReportNotDurable(OSError):
    """`os.replace` already put the new file at `dest`, but the directory
    `fsync` that makes the rename durable failed: the caller must treat the
    publication as FAILED and retract / overwrite the committed file -- through
    the PINNED directory fd `dfd` this exception owns (never by re-opening the
    path, which may name another directory by now), and only while `name` in it
    is still the committed inode `ident` (`replace_committed` / `retract_committed`).
    `close()` releases `dfd` once recovery finished."""

    replaced = True

    def __init__(self, errno_: int | None, msg: str, *, dfd: int = -1, name: str = "", ident: tuple[int, int] | None = None, dest: str = "") -> None:
        super().__init__(errno_, msg)
        self.dfd, self.name, self.ident, self.dest = dfd, name, ident, dest

    def close(self) -> None:
        if self.dfd >= 0:
            fd, self.dfd = self.dfd, -1
            with contextlib.suppress(OSError):
                os.close(fd)


class StagedFile:
    """A fully written + `fsync`ed temp file next to `dest`, not yet visible
    there: `commit()` is THE commit point (`os.replace` + directory `fsync`),
    `discard()` unlinks it. Both are idempotent and release the directory fd
    (except a failed directory `fsync`, which hands it to `ReportNotDurable`)."""

    def __init__(self, dfd: int, tmp: str, name: str, dest: str) -> None:
        self.dfd, self.tmp, self.name, self.dest = dfd, tmp, name, dest

    def discard(self) -> None:
        if self.dfd < 0:
            return
        try:
            with contextlib.suppress(OSError):
                os.unlink(self.tmp, dir_fd=self.dfd)
        finally:
            os.close(self.dfd)
            self.dfd = -1

    def commit(self, abort_if: Callable[[], object] | None = None, expect_ident: tuple[int, int] | None = None) -> bool:
        """`os.replace` the temp onto `dest`, then `fsync` the directory.

        `abort_if` is called IMMEDIATELY before `os.replace` (the caller's
        pending-signal check): a truthy result discards the temp, leaves `dest`
        untouched and returns False. `expect_ident`: only replace while `dest`
        is still that `(st_dev, st_ino)` (recovery of a committed file).

        An error BEFORE the rename unlinks the temp and leaves `dest` as it was;
        an error AFTER it (the directory `fsync`) raises `ReportNotDurable`,
        which keeps the pinned directory fd and the committed file's identity
        for the recovery: never reported as success. True once durable."""
        if self.dfd < 0:
            raise GateError(f"{self.dest}: staged file already committed or discarded")
        try:
            tst = os.stat(self.tmp, dir_fd=self.dfd, follow_symlinks=False)
            if expect_ident is not None:
                cur = os.stat(self.name, dir_fd=self.dfd, follow_symlinks=False)
                if (cur.st_dev, cur.st_ino) != expect_ident:
                    raise GateError(f"{self.dest} is no longer the committed file {expect_ident}; not replacing it")
            if abort_if is not None and abort_if():
                self.discard()
                return False
            os.replace(self.tmp, self.name, src_dir_fd=self.dfd, dst_dir_fd=self.dfd)
        except BaseException:
            self.discard()
            raise
        dfd, self.dfd = self.dfd, -1
        try:
            os.fsync(dfd)
        except OSError as exc:
            raise ReportNotDurable(exc.errno, f"{self.dest} was renamed into place but the directory fsync failed: {exc.strerror or exc}",
                                   dfd=dfd, name=self.name, ident=(tst.st_dev, tst.st_ino), dest=self.dest) from exc  # fmt: skip
        except BaseException:
            os.close(dfd)
            raise
        os.close(dfd)
        return True


def stage_file(dest: pathlib.Path | str, data: bytes, mode: int = 0o644, write: Callable[[int, Any], int] | None = None, *, dir_fd: int | None = None) -> StagedFile:
    """Stage `data` for an atomic publication at `dest` without following
    anything at `dest`: a uniquely named temp file is created EXCLUSIVELY in
    dest's directory (`O_CREAT | O_EXCL | O_NOFOLLOW`), written completely (a
    `memoryview` loop over short writes) and `fsync`ed. Nothing is visible at
    `dest` until `StagedFile.commit()`. On any error the temp file is unlinked.
    Opening the directory may fail (propagated). `dir_fd`: stage in THAT
    already-open directory (a duplicate is kept; the path's directory part is
    never resolved again). `write` is injectable for tests."""
    write = os.write if write is None else write
    dest_s = os.fspath(dest)
    parent, name = os.path.split(dest_s)
    if not name:
        raise GateError(f"report path {dest_s!r} names no file")
    if dir_fd is not None:
        dfd = os.dup(dir_fd)
        os.set_inheritable(dfd, False)
    else:
        dfd = os.open(parent or ".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        tmp, fd = "", -1
        for _ in range(64):
            tmp = f".{name}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=dfd)
                break
            except FileExistsError:
                continue
        if fd < 0:
            raise GateError(f"cannot create a unique temp file next to {dest_s}")
        try:
            try:
                view, off = memoryview(data), 0
                while off < len(view):
                    n = write(fd, view[off:])
                    if not isinstance(n, int) or n <= 0:
                        raise OSError(f"write to {tmp} made no progress ({n!r})")
                    off += n
                os.fsync(fd)
            finally:
                os.close(fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=dfd)
            raise
    except BaseException:
        os.close(dfd)
        raise
    return StagedFile(dfd, tmp, name, dest_s)


def atomic_publish(dest: pathlib.Path | str, data: bytes, mode: int = 0o644, write: Callable[[int, Any], int] | None = None) -> None:
    """`stage_file` + `StagedFile.commit`: `dest` atomically holds `data` (a
    pre-planted symlink at `dest` is replaced itself, its target never opened).
    Every error propagates, including the directory open and the post-rename
    directory `fsync` (`ReportNotDurable`, after which `dest` already holds
    `data`); before the rename `dest` is left exactly as it was."""
    try:
        stage_file(dest, data, mode, write).commit()
    except ReportNotDurable as exc:
        exc.close()
        raise


def retract_committed(nd: ReportNotDurable) -> str | None:
    """Unlink the committed (non-durable) file `nd.name` THROUGH the pinned
    directory fd `nd.dfd`, only while it is still the committed inode
    `nd.ident`, then `fsync` that directory. None on success."""
    try:
        st = os.stat(nd.name, dir_fd=nd.dfd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"cannot lstat {nd.dest}: {exc}"
    if (st.st_dev, st.st_ino) != nd.ident:
        return f"{nd.dest} is no longer the committed file {nd.ident} (now {(st.st_dev, st.st_ino)}); not removing it"
    try:
        os.unlink(nd.name, dir_fd=nd.dfd)
        os.fsync(nd.dfd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"cannot unlink {nd.dest}: {exc}"
    return None


def replace_committed(nd: ReportNotDurable, data: bytes) -> str | None:
    """Recovery of a non-durable publication: replace the committed file
    `nd.name` with `data` THROUGH the pinned directory fd `nd.dfd` (staged,
    `fsync`ed, `os.replace` only while `nd.name` is still `nd.ident`, directory
    `fsync`); if that is impossible, unlink it (`retract_committed`). Never
    re-resolves the report path. None iff `data` is in place durably; else
    what went wrong (`"... not durable either"` when `data` is in place but its
    directory fsync failed too). `nd.dfd` stays open (the caller closes `nd`)."""
    try:
        staged = stage_file(nd.dest, data, dir_fd=nd.dfd)
    except (OSError, GateError) as exc:
        err = retract_committed(nd)
        return f"cannot stage the FAIL report ({exc}); " + (f"and cannot remove the committed one: {err}" if err else "removed the committed one")
    try:
        staged.commit(expect_ident=nd.ident)
    except ReportNotDurable as exc2:
        exc2.close()
        return f"the FAIL report replaced it, but is not durable either: {exc2}"
    except (OSError, GateError) as exc:
        err = retract_committed(nd)
        return f"cannot replace it with the FAIL report ({exc}); " + (f"and cannot remove it: {err}" if err else "removed it")
    return None


def retract_file(dest: pathlib.Path | str) -> str | None:
    """Unlink `dest` itself (never following a symlink); None on success."""
    parent, name = os.path.split(os.fspath(dest))
    try:
        dfd = os.open(parent or ".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as exc:
        return f"cannot open {parent or '.'}: {exc}"
    try:
        os.unlink(name, dir_fd=dfd)
        os.fsync(dfd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"cannot unlink {dest}: {exc}"
    finally:
        os.close(dfd)
    return None


def write_random_file(path: pathlib.Path, size: int) -> str:
    """`size` random bytes at `path` (0600); returns the SHA-256 hex digest."""
    h = hashlib.sha256()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            left = size
            while left:
                chunk = os.urandom(min(left, 1 << 20))
                fh.write(chunk)
                h.update(chunk)
                left -= len(chunk)
    except BaseException:
        path.unlink(missing_ok=True)  # never leave a partial source behind
        raise
    return h.hexdigest()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def add_common_args(ap: argparse.ArgumentParser, default_work_dir: str) -> None:
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--fake-runtime", action="store_true", help="Unprivileged pre-flight (default; never PASS)")
    mode.add_argument("--node-local", action="store_true", help="Real containers on this Linux node (root)")
    ap.add_argument("--bin-dir", default="", help="Directory holding the release rustkube-server-single (+ anchor/rt/launch)")
    ap.add_argument("--kubectl", default="", help="Comma-separated pinned kubectl slots (default: all of versions.json)")
    ap.add_argument("--cache-dir", default=str(skew_install.default_cache_dir()), help="Pinned kubectl cache")
    ap.add_argument("--work-dir", default=default_work_dir, help="Base work directory (a fresh run directory is made inside)")
    ap.add_argument("--cni-bin-dir", default="", help="Pre-installed CNI plugins (ptp, host-local); --node-local only")
    ap.add_argument("--busybox", default="", help="Static busybox for the real-mode image (default: `which busybox`)")
    ap.add_argument("--node-ip", default="", help="Routable non-loopback node IPv4 (--node-local only; default: the default-route source address)")
    ap.add_argument("--keep-workdir", action="store_true", help="Keep the run directory (server.log, data)")
    ap.add_argument("--report", default="", help="Write the JSON report here")
    ap.add_argument("--self-test", action="store_true", help="Run the unit tests and mock-server checks only")


def resolve_mode(args: argparse.Namespace) -> str:
    return MODE_REAL if args.node_local else MODE_FAKE


def resolve_slots(spec: str, pinned: Sequence[str]) -> list[str]:
    """`--kubectl 1.36,1.38` -> ['1.36', '1.38']; unknown / duplicate / empty -> GateError."""
    if not spec.strip():
        return list(pinned)
    slots = [s.strip() for s in spec.split(",")]
    expect(all(slots), f"empty kubectl slot in {spec!r}")
    bad = [s for s in slots if s not in pinned]
    expect(not bad, f"unknown kubectl slot(s) {bad}; pinned: {', '.join(pinned)}")
    expect(len(set(slots)) == len(slots), f"duplicate kubectl slot in {spec!r}")
    return slots


def validate_args(args: argparse.Namespace) -> list[str]:
    """Problems with the parsed CLI (empty list when it is runnable)."""
    if args.self_test:
        return []
    errs = []
    if not args.bin_dir:
        errs.append("--bin-dir is required (the directory holding the release rustkube-server-single)")
    if args.cni_bin_dir and not args.node_local:
        errs.append("--cni-bin-dir only applies to --node-local")
    if args.busybox and not args.node_local:
        errs.append("--busybox only applies to --node-local")
    node_ip = getattr(args, "node_ip", "")
    if node_ip:
        if not args.node_local:
            errs.append("--node-ip only applies to --node-local")
        else:
            problem = node_ip_problem(node_ip)
            if problem:
                errs.append(f"--node-ip {node_ip!r}: {problem}")
    return errs


def node_ip_problem(ip: str) -> str | None:
    """Why `ip` cannot be the real node's `--node-ip` (None when it can): it
    must be a unicast IPv4 address the API server's node-proxy SSRF guard
    accepts -- never loopback, link-local, unspecified or multicast."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "not an IP address"
    if addr.version != 4:
        return "not an IPv4 address"
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        return "loopback / link-local / unspecified / multicast / reserved addresses are refused by the node-proxy SSRF guard"
    return None


def detect_node_ipv4() -> str:
    """This host's routable IPv4 address: the source address the kernel picks
    for the default route (a connected UDP socket sends nothing)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.1", 9))
            ip = str(s.getsockname()[0])
        except OSError as exc:
            raise GateError(f"cannot detect the node IPv4 address (no default route?): {exc}; pass --node-ip") from None
    problem = node_ip_problem(ip)
    expect(problem is None, f"detected node IPv4 {ip!r} is unusable ({problem}); pass --node-ip")
    return ip


def required_bins(mode: str) -> tuple[str, ...]:
    return REAL_BINS if mode == MODE_REAL else FAKE_BINS


def missing_bins(bin_dir: pathlib.Path, mode: str) -> list[str]:
    return [str(bin_dir / b) for b in required_bins(mode) if not os.access(bin_dir / b, os.X_OK)]


# ---------------------------------------------------------------------------
# Server argv
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class RealNodeArgs:
    rt_socket: pathlib.Path
    runtime_bin_dir: pathlib.Path
    cgroup_parent: pathlib.Path
    cni_conf_dir: pathlib.Path
    cni_bin_dir: pathlib.Path
    registry: str  # host:port of the loopback OCI registry
    node_ip: str  # routable non-loopback node IPv4 (`node_ip_problem` is None)


def server_argv(
    bin_dir: pathlib.Path,
    data_dir: pathlib.Path,
    *,
    api_port: int,
    metrics_port: int,
    mode: str,
    node_name: str = NODE_NAME,
    real: RealNodeArgs | None = None,
) -> list[str]:
    """The exact command line of the shipped server for `mode`."""
    expect(mode in (MODE_FAKE, MODE_REAL), f"unknown mode {mode!r}")
    expect((mode == MODE_REAL) == (real is not None), "real-node arguments are required exactly in --node-local mode")
    expect(0 < api_port < 65536 and 0 < metrics_port < 65536 and api_port != metrics_port, "invalid ports")
    argv = [
        str(bin_dir / SERVER_BIN), "server", "--single-node",
        "--data-dir", str(data_dir),
        "--bind-addr", f"127.0.0.1:{api_port}",
        "--advertise-host", "127.0.0.1",
        "--metrics-bind-addr", f"127.0.0.1:{metrics_port}",
        "--node-name", node_name,
        "--node-ip", FAKE_NODE_IP if real is None else real.node_ip,
        "--wal-fdatasync", "--allow-volatile-wal",
    ]  # fmt: skip
    if real is not None:
        problem = node_ip_problem(real.node_ip)
        expect(problem is None, f"--node-local --node-ip {real.node_ip!r}: {problem}")
    if real is None:
        argv += ["--fake-runtime", "--no-proxy"]
    else:
        argv += [
            "--spawn-runtime", "--stop-runtime-on-exit", "--no-proxy",
            "--pod-cidr", POD_CIDR,
            "--runtime-socket", str(real.rt_socket),
            "--runtime-bin-dir", str(real.runtime_bin_dir),
            "--rt-cgroup-parent", str(real.cgroup_parent),
            "--cni-conf-dir", str(real.cni_conf_dir),
            "--cni-bin-dir", str(real.cni_bin_dir),
            "--insecure-registry", real.registry,
        ]  # fmt: skip
    return argv


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# ---------------------------------------------------------------------------
# Child processes + signals
# ---------------------------------------------------------------------------

_CHILDREN: dict[int, subprocess.Popen[Any]] = {}
_CHILD_LOCK = threading.Lock()


def register_child(p: subprocess.Popen[Any]) -> None:
    with _CHILD_LOCK:
        _CHILDREN[p.pid] = p


def unregister_child(p: subprocess.Popen[Any]) -> None:
    with _CHILD_LOCK:
        _CHILDREN.pop(p.pid, None)


#: `peek_exit` of a child whose exit status was lost (reaped by someone else).
STATUS_LOST = -255


def peek_exit(p: subprocess.Popen[Any]) -> int | None:
    """The child's exit status WITHOUT reaping it (`waitid(WNOWAIT)`), None while
    it runs. An exited-but-unreaped leader keeps its PID, so its PGID / SID can
    not be reused and signalling the group stays exact."""
    if p.returncode is not None:
        return p.returncode
    try:
        r = os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        # Reaped behind Popen's back (e.g. SIGCHLD=SIG_IGN): the real status is
        # gone. Popen would record ECHILD as 0 -- never evidence of success.
        p.poll()
        p.returncode = STATUS_LOST
        return STATUS_LOST
    if r is None or r.si_pid == 0:
        return None
    return r.si_status if r.si_code == os.CLD_EXITED else -r.si_status


def wait_exit_nowait(p: subprocess.Popen[Any], timeout: float) -> int | None:
    """Wait up to `timeout` for the child to exit, without reaping it."""
    deadline = time.monotonic() + timeout
    while True:
        rc = peek_exit(p)
        if rc is not None or time.monotonic() >= deadline:
            return rc
        time.sleep(0.02)


def kill_group(p: subprocess.Popen[Any], sig: int = signal.SIGKILL) -> None:
    """Signal the child's process group. Never once Popen has reaped the leader:
    from then on its PID (= PGID) may belong to an unrelated process. (Never
    `Popen.send_signal`: it `poll()`s first, which would reap the leader.)"""
    if p.returncode is not None:
        return
    try:
        os.killpg(p.pid, sig)
    except (ProcessLookupError, PermissionError):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(p.pid, sig)


def pgid_live_members(pgid: int, exclude: int | None = None) -> list[int]:
    """Live (non-zombie) processes in process group `pgid` (from /proc/<pid>/stat
    only, cheap enough to poll), except `exclude`."""
    out = []
    try:
        names = os.listdir("/proc")
    except OSError:
        return out
    for name in names:
        if not name.isdigit() or int(name) == exclude:
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as fh:
                raw = fh.read()
            rest = raw[raw.rindex(b")") + 2 :].split(b" ")
            if rest[0] not in (b"Z", b"X") and int(rest[2]) == pgid:
                out.append(int(name))
        except (OSError, ValueError, IndexError):
            continue
    return out


def group_alive(p: subprocess.Popen[Any]) -> bool:
    """The leader still runs, or (exited, unreaped: PGID pinned) a member of its group does."""
    return peek_exit(p) is None or bool(pgid_live_members(p.pid, exclude=p.pid))


def stop_group(p: subprocess.Popen[Any], sig: int = signal.SIGINT, grace: float = 5.0) -> int | None:
    """Stop the child's WHOLE process group, then reap the leader -- in that
    order, always: while the leader is unreaped (exited or not) its PID = PGID
    cannot be reused, so the group is signalled with `sig` even when the
    leader already exited (members that outlived it), waited on for `grace`
    (leader AND members), escalated to SIGKILL, and only then is the leader
    reaped. A child Popen already reaped is never signalled again (PID reuse)."""
    if p.returncode is None:
        kill_group(p, sig)
        deadline = time.monotonic() + grace
        while group_alive(p) and time.monotonic() < deadline:
            time.sleep(0.02)
        deadline = time.monotonic() + 10.0
        while group_alive(p) and time.monotonic() < deadline:
            kill_group(p, signal.SIGKILL)
            time.sleep(0.02)
        if p.returncode is None:  # final sweep while the leader still pins the PGID
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(p.pid, signal.SIGKILL)
            with contextlib.suppress(subprocess.TimeoutExpired):
                p.wait(timeout=10)
    unregister_child(p)
    return p.returncode


def start_signal_blocked(thread: threading.Thread) -> None:
    """Start `thread` with SIGINT/SIGTERM blocked (a new thread inherits the
    creator's mask): a process-directed SIGINT/SIGTERM is then only ever
    delivered to the main thread, where `term_signals_blocked` keeps it
    kernel-pending -- visible to the pre-rename check -- across a commit."""
    old = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
    try:
        thread.start()
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


class StreamPump:
    """Owns a child's pipes: ONE thread multiplexes them with `select` on raw,
    non-blocking fds (feeding `stdin_data`, then closing stdin; appending
    stdout / stderr to the given buffers). `finish(drain)` waits at most `drain`
    seconds for EOF -- a descendant that escaped the process group and still
    holds a pipe open cannot hang teardown -- then stops the thread and closes
    every pipe itself; the thread has exited by then, so no `close()` can block
    on a reader holding the file object's lock."""

    def __init__(self, proc: subprocess.Popen[Any], out: bytearray, err: bytearray, lock: threading.Lock,
                 stdin_data: bytes | None = None) -> None:  # fmt: skip
        self.proc, self.lock = proc, lock
        self.readers: dict[int, bytearray] = {}
        #: The fds of stdout / stderr (None when not piped).
        self.out_fd = proc.stdout.fileno() if proc.stdout is not None else None
        self.err_fd = proc.stderr.fileno() if proc.stderr is not None else None
        for fh, buf in ((proc.stdout, out), (proc.stderr, err)):
            if fh is not None:
                os.set_blocking(fh.fileno(), False)
                self.readers[fh.fileno()] = buf
        #: Readers that reached EOF (written only by the pump thread).
        self.eof_fds: set[int] = set()
        self.wfd: int | None = None
        self.pending = memoryview(stdin_data or b"")
        if stdin_data is not None and proc.stdin is not None:
            self.wfd = proc.stdin.fileno()
            os.set_blocking(self.wfd, False)
        self.stop_ev = threading.Event()
        self.eof = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        start_signal_blocked(self.thread)

    def _close_stdin(self) -> None:
        self.wfd = None
        if self.proc.stdin is not None:
            with contextlib.suppress(OSError):
                self.proc.stdin.close()

    def _run(self) -> None:
        open_r = set(self.readers)
        if self.wfd is not None and not self.pending:
            self._close_stdin()
        while (open_r or self.wfd is not None) and not self.stop_ev.is_set():
            w = [self.wfd] if self.wfd is not None else []
            try:
                r, wr, _ = select.select(list(open_r), w, [], 0.05)
            except (OSError, ValueError):
                break
            for fd in r:
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                if chunk:
                    with self.lock:
                        self.readers[fd].extend(chunk)
                else:
                    open_r.discard(fd)
                    self.eof_fds.add(fd)
            if wr and self.wfd is not None:
                try:
                    n = os.write(self.wfd, self.pending[:65536])
                    self.pending = self.pending[n:]
                except BlockingIOError:
                    pass
                except OSError:  # EPIPE: the reader is gone; the rest is undeliverable
                    self.pending = memoryview(b"")
                if not self.pending:
                    self._close_stdin()
        if not open_r:
            self.eof.set()

    def finish(self, drain: float = 2.0) -> bool:
        """Wait up to `drain` for EOF on stdout/stderr, then stop and close
        everything. True iff every pipe reached EOF (nothing was cut off);
        `stdout_complete` / `stderr_complete` say which one did."""
        self.eof.wait(timeout=max(0.0, drain))
        self.stop_ev.set()
        self.thread.join(timeout=5)
        complete = self.eof.is_set() and not self.thread.is_alive()
        if not self.thread.is_alive():
            for fh in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                if fh is not None:
                    with contextlib.suppress(OSError):
                        fh.close()
        return complete

    @property
    def stdout_complete(self) -> bool:
        return self.out_fd is None or self.out_fd in self.eof_fds

    @property
    def stderr_complete(self) -> bool:
        return self.err_fd is None or self.err_fd in self.eof_fds


def kill_all_children() -> None:
    with _CHILD_LOCK:
        procs = list(_CHILDREN.values())
    for p in procs:
        stop_group(p, signal.SIGKILL, grace=2.0)


#: Set once the run's verdict is COMMITTED (`SignalGuard.absorb`): the report
#: on disk and the exit code are final, so every later SIGINT/SIGTERM (here, in
#: `main_for`'s handler, and until the process exits) is absorbed, never turned
#: into an exit code that contradicts the committed report.
_COMMITTED = False


class SignalGuard:
    """SIGINT/SIGTERM raise `Interrupted` in the main thread, except inside
    `deferred()` (spawn + register), where they are held until it ends and
    then raised, and inside `held()` (teardown + report), where they are only
    RECORDED: `held()` never raises, so nothing escapes a `finally` block, and
    the caller collects the signal with `take_pending()`. After `absorb()` (the
    commit point passed) every signal is ignored."""

    def __init__(self) -> None:
        self.depth = 0
        self.pending: int | None = None
        self.old: dict[int, Any] = {}
        self.absorbing = False

    def __enter__(self) -> SignalGuard:
        for s in (signal.SIGINT, signal.SIGTERM):
            self.old[s] = signal.signal(s, self._handle)
        return self

    def __exit__(self, *exc: Any) -> None:
        for s, h in self.old.items():
            signal.signal(s, h)

    def _handle(self, signum: int, _frame: Any) -> None:
        if self.absorbing:
            return
        if self.depth:
            if self.pending is None:  # the FIRST signal decides the exit code
                self.pending = signum
            return
        raise Interrupted(signum)

    def take_pending(self) -> int | None:
        s, self.pending = self.pending, None
        return None if self.absorbing else s

    def absorb(self) -> None:
        """The commit point passed (report published + exit code decided):
        from now on SIGINT/SIGTERM are absorbed -- by this guard, and after it
        is left by `main_for`'s handler (`_COMMITTED`) -- so the exit code
        always matches the committed report. Call it while `held()` is active:
        there is no window in which a signal could still raise."""
        global _COMMITTED
        _COMMITTED = True
        self.absorbing = True
        self.pending = None

    @contextlib.contextmanager
    def deferred(self) -> Any:
        self.depth += 1
        try:
            yield
        finally:
            self.depth -= 1
            if not self.depth and self.pending is not None:
                raise Interrupted(self.take_pending() or signal.SIGTERM)

    @contextlib.contextmanager
    def held(self) -> Any:
        """Record (never raise) SIGINT/SIGTERM for the duration."""
        self.depth += 1
        try:
            yield
        finally:
            self.depth -= 1


_GUARD: SignalGuard | None = None


@contextlib.contextmanager
def deferred_signals() -> Any:
    if _GUARD is None:
        yield
    else:
        with _GUARD.deferred():
            yield


def spawn(cmd: Sequence[str], **kw: Any) -> subprocess.Popen[Any]:
    with deferred_signals():
        p = subprocess.Popen(list(cmd), start_new_session=True, **kw)
        register_child(p)
    return p


# ---------------------------------------------------------------------------
# kubectl
# ---------------------------------------------------------------------------

KLOG_LINE_RE = re.compile(r"^[IWEF]\d{4} \d{2}:\d{2}:\d{2}\.\d+\s+\d+ [^\]]+\] ")


def strip_klog(stderr: str) -> str:
    """kubectl stderr without klog (`-v`) lines and their indented continuations."""
    out: list[str] = []
    in_klog = False
    for line in stderr.splitlines(keepends=True):
        if KLOG_LINE_RE.match(line):
            in_klog = True
            continue
        if in_klog and (line.startswith(("\t", " ", ">")) or line.strip() == ">"):
            continue
        in_klog = False
        out.append(line)
    return "".join(out)


#: `KResult.rc` of a kubectl whose stdout / stderr did not reach EOF within the
#: bounded drain (`PIPE_DRAIN_S`): its output may be cut off, so it is never
#: evidence -- not for an `rc == 0` check, and (outside 1..123) not for an
#: expected clean failure either. The kubectl's own status is `exit_rc`.
RC_CAPTURE_INCOMPLETE = 125


@dataclasses.dataclass
class KResult:
    argv: list[str]
    rc: int
    out: bytes
    err: str
    #: stdout / stderr reached EOF (the capture is complete), from `StreamPump.finish`.
    stdout_complete: bool = True
    stderr_complete: bool = True
    #: kubectl's own exit status (`rc` is RC_CAPTURE_INCOMPLETE when the capture was cut off).
    exit_rc: int | None = None

    @property
    def drain_timed_out(self) -> bool:
        return not (self.stdout_complete and self.stderr_complete)

    @property
    def complete(self) -> bool:
        """The capture is evidence at all: both streams reached EOF and `rc`
        is a real kubectl status (not RC_CAPTURE_INCOMPLETE / the 124 timeout)."""
        return self.stdout_complete and self.stderr_complete and self.rc not in (RC_CAPTURE_INCOMPLETE, 124)

    @property
    def stdout(self) -> str:
        return self.out.decode("utf-8", "replace")

    def brief(self) -> str:
        cut = f" INCOMPLETE CAPTURE (kubectl rc={self.exit_rc}, stdout_complete={self.stdout_complete}, stderr_complete={self.stderr_complete})" if self.drain_timed_out else ""
        return f"rc={self.rc}{cut} stdout={self.stdout[:400]!r} stderr={strip_klog(self.err)[:600]!r}"


#: How long teardown waits for a stopped child's pipes to reach EOF before it
#: cuts them off (a descendant outside the process group may still hold them).
PIPE_DRAIN_S = 2.0


class BgProc:
    """A background kubectl (`logs -f`, `port-forward`, `proxy`, `attach`).
    Liveness never reaps (`peek_exit`), so `stop()` always signals the whole
    process group before the leader is reaped; pipes are drained with a bound
    (`StreamPump`). `stop()` is idempotent: once stopped (and reaped) it never
    signals again."""

    def __init__(self, argv: list[str], env: dict[str, str], cwd: pathlib.Path, stdin: bool = False) -> None:
        self.argv = argv
        self.out = bytearray()
        self.err = bytearray()
        self.lock = threading.Lock()
        self.stopped = False
        self.stop_rc: int | None = None
        #: After `stop()`: stdout / stderr reached EOF within the bounded drain.
        self.capture_complete: bool | None = None
        self.proc = spawn(
            argv, env=env, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
        )  # fmt: skip
        self.pump = StreamPump(self.proc, self.out, self.err, self.lock)

    def stdout(self) -> str:
        with self.lock:
            return bytes(self.out).decode("utf-8", "replace")

    def stderr(self) -> str:
        with self.lock:
            return bytes(self.err).decode("utf-8", "replace")

    def write(self, data: bytes) -> None:
        if self.proc.stdin is not None:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()

    def close_stdin(self) -> None:
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            self.proc.stdin.close()

    def alive(self) -> bool:
        """Never reaps (`waitid(WNOWAIT)`): an exited leader keeps pinning its
        PGID until `stop()` has signalled the group."""
        return not self.stopped and peek_exit(self.proc) is None

    def exit_status(self) -> int | None:
        return self.stop_rc if self.stopped else peek_exit(self.proc)

    def wait_for(self, pred: Callable[[str], Any], desc: str, timeout: float = 30.0) -> Any:
        deadline = time.monotonic() + timeout
        while True:
            got = pred(self.stdout())
            if got:
                return got
            if not self.alive():
                time.sleep(0.2)  # let the pump drain
                got = pred(self.stdout())
                if got:
                    return got
                raise GateError(f"{desc}: kubectl exited rc={self.exit_status()} stdout={self.stdout()[-400:]!r} stderr={strip_klog(self.stderr())[-600:]!r}")
            if time.monotonic() > deadline:
                raise GateError(f"{desc}: timed out after {timeout:.0f}s stdout={self.stdout()[-400:]!r} stderr={strip_klog(self.stderr())[-600:]!r}")
            time.sleep(0.05)

    def wait_exit(self, timeout: float) -> int | None:
        """The leader's exit status once it exited (unreaped), None on timeout."""
        return wait_exit_nowait(self.proc, timeout)

    def stop(self, sig: int = signal.SIGINT) -> int | None:
        if self.stopped:
            return self.stop_rc
        self.stopped = True
        rc = self.stop_rc = stop_group(self.proc, sig)  # group first, then reap
        # Bounded: an escaped holder of the pipes cannot hang this (recorded, never assumed complete).
        self.capture_complete = self.pump.finish(PIPE_DRAIN_S)
        return rc


def bg_capture_errors(b: Any, what: str) -> list[str]:
    """A STOPPED background kubectl's transcript is evidence only if its
    stdout AND stderr reached EOF within the bounded drain
    (`BgProc.capture_complete is True`): a partial transcript -- a writer that
    outlived the drain -- never passes a row, whatever it contains."""
    complete = getattr(b, "capture_complete", None)
    if complete is True:
        return []
    why = "not stopped yet" if complete is None else "stdout/stderr still open after the bounded drain: the transcript may be cut off"
    return [f"{what}: kubectl output capture incomplete ({why})"]


class Kubectl:
    """One pinned kubectl slot against the server's admin kubeconfig."""

    def __init__(self, binary: pathlib.Path, slot: str, version: str, kubeconfig: pathlib.Path, home: pathlib.Path) -> None:
        self.binary, self.slot, self.version, self.kubeconfig, self.home = binary, slot, version, kubeconfig, home
        self.bg_procs: list[BgProc] = []

    def env(self, transport: str | None = None) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home),
            "KUBECONFIG": str(self.kubeconfig),
            "KUBECACHEDIR": str(self.home / ".kube" / "cache"),
            "LANG": "C.UTF-8",
        }
        if transport is not None:
            expect(transport in TRANSPORTS, f"unknown transport {transport!r}")
            env.update(TRANSPORTS[transport])
        return env

    def global_flags(self, args: Sequence[str], transport: str | None = None) -> list[str]:
        """`--as=<SPDY_FALLBACK_USER>` on a streaming command of the SPDY leg of
        a kubectl without the SPDY opt-out (see `spdy_via_fallback`)."""
        if spdy_via_fallback(self.slot, transport) and args and args[0] in STREAM_VERBS:
            return [f"--as={SPDY_FALLBACK_USER}"]
        return []

    def argv(self, args: Sequence[str], transport: str | None = None) -> list[str]:
        return [str(self.binary), *self.global_flags(args, transport), *args]

    def run(self, *args: str, stdin: bytes | None = None, timeout: float = 60.0, transport: str | None = None) -> KResult:
        """Run kubectl to completion (rc 124 on timeout). The leader is never
        reaped before its process group was signalled, and the pipes are
        drained with a bound, so a descendant holding stdout cannot hang it.
        A drain that timed out (a pipe still open after `PIPE_DRAIN_S`) means
        the output may be truncated: `rc` is then RC_CAPTURE_INCOMPLETE (the
        kubectl status is kept in `exit_rc`), so it never counts as evidence."""
        argv = self.argv(args, transport)
        out, err, lock = bytearray(), bytearray(), threading.Lock()
        p = spawn(
            argv, env=self.env(transport), cwd=self.home, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
        )  # fmt: skip
        pump = StreamPump(p, out, err, lock, stdin_data=stdin)
        rc: int | None = None
        try:
            rc = wait_exit_nowait(p, timeout)
        finally:
            stop_group(p, signal.SIGKILL, grace=1.0)
            pump.finish(PIPE_DRAIN_S)
        rc = 124 if rc is None else p.returncode if p.returncode is not None else rc
        res = KResult(argv, rc, bytes(out), bytes(err).decode("utf-8", "replace"),
                      stdout_complete=pump.stdout_complete, stderr_complete=pump.stderr_complete, exit_rc=rc)  # fmt: skip
        if res.drain_timed_out and rc != 124:
            res.rc = RC_CAPTURE_INCOMPLETE
        return res

    def ok(self, *args: str, **kw: Any) -> KResult:
        r = self.run(*args, **kw)
        expect(r.rc == 0, f"kubectl {' '.join(args)}: {r.brief()}")
        return r

    def json(self, *args: str) -> Any:
        return json.loads(self.ok(*args, "-o", "json").stdout)

    def apply(self, obj: dict[str, Any]) -> None:
        self.ok("apply", "-f", "-", stdin=json.dumps(obj).encode())

    def bg(self, *args: str, transport: str | None = None, stdin: bool = False) -> BgProc:
        with deferred_signals():  # registered before a held SIGINT/SIGTERM is delivered
            b = BgProc(self.argv(args, transport), self.env(transport), self.home, stdin=stdin)
            self.bg_procs.append(b)
        return b

    def stop_all_bg(self) -> None:
        """Stop every background kubectl not stopped yet (never re-signals a stopped one)."""
        procs, self.bg_procs = self.bg_procs, []
        for b in procs:
            if not getattr(b, "stopped", False):
                b.stop(signal.SIGKILL)


# -- transport evidence (kubectl -v=8) ---------------------------------------

_WS_V5_RE = re.compile(r"(?i)sec-websocket-protocol[^\n]*v5\.channel\.k8s\.io")
_WS_PF_RE = re.compile(r"(?i)sec-websocket-protocol[^\n]*SPDY/3\.1\+portforward\.k8s\.io")
_SPDY_RC_RE = re.compile(r"(?i)x-stream-protocol-version[^\n]*?(?<![\w.])(v[1-4]\.)?channel\.k8s\.io")
_SPDY_PF_RE = re.compile(r"(?i)x-stream-protocol-version[^\n]*(?<![+\w])portforward\.k8s\.io")
# client-go remotecommand/fallback.go and portforward/fallback_dialer.go (V(4)).
_FALLBACK_RE = re.compile(r"(?i)remotecommand fallback|fallback to secondary dialer|falling back to spdy")
# The WebSocket upgrade was rejected by authorization: the `-v=8` response line
# (`status="403 Forbidden"`) or the upstream Forbidden Status text in the fallback error.
_WS_REJECTED_RE = re.compile(r"(?i)\b403 Forbidden\b|status=\"?403\b|\bis forbidden\b")


def transport_evidence(stderr: str) -> dict[str, bool]:
    """What a kubectl `-v=8` stderr proves about the stream transport it used."""
    return {
        "ws_remotecommand_v5": bool(_WS_V5_RE.search(stderr)),
        "ws_portforward": bool(_WS_PF_RE.search(stderr)),
        "spdy_remotecommand": bool(_SPDY_RC_RE.search(stderr)),
        "spdy_portforward": bool(_SPDY_PF_RE.search(stderr)),
        "fallback": bool(_FALLBACK_RE.search(stderr)),
        "ws_rejected": bool(_WS_REJECTED_RE.search(stderr)),
    }


_SWITCHING_RE = re.compile(r"(?i)\b101 Switching Protocols\b")
# kubectl attach / run --attach: "error attaching to ..., falling back to logs"
_LOGS_FALLBACK_RE = re.compile(r"(?i)falling back to logs")


def upgrade_errors(stderr: str, subresource: str) -> list[str]:
    """One kubectl process's `-v=8` stderr: a request to `pods/<p>/<subresource>`
    answered `101 Switching Protocols` (a live stream, not a replay), and no
    `falling back to logs`."""
    errs = []
    if not re.search(rf"/pods/[^/\s\"'?]+/{re.escape(subresource)}\b", stderr):
        errs.append(f"{subresource}: kubectl -v=8 shows no request to pods/<pod>/{subresource}")
    if not _SWITCHING_RE.search(stderr):
        errs.append(f"{subresource}: kubectl -v=8 shows no `101 Switching Protocols` response (no live upgrade)")
    if _LOGS_FALLBACK_RE.search(stderr):
        errs.append(f"{subresource}: kubectl fell back to logs (replayed output, not a live {subresource})")
    return errs


#: Per kind: (WebSocket offer header, SPDY request header, client-go fallback line).
_KIND_RES = {
    "remotecommand": (_WS_V5_RE, _SPDY_RC_RE, re.compile(r"(?i)remotecommand fallback|falling back to spdy")),
    "portforward": (_WS_PF_RE, _SPDY_PF_RE, re.compile(r"(?i)fallback to secondary dialer|falling back to spdy")),
}
#: The streaming subresource URLs of each kind (`/pods/<pod>/<sub>`, query or quote after).
_KIND_URL_RES = {
    "remotecommand": re.compile(r"/pods/[^/\s\"'?]+/(?:exec|attach)(?=[?\s\"']|$)"),
    "portforward": re.compile(r"/pods/[^/\s\"'?]+/portforward(?=[?\s\"']|$)"),
}
#: The stream protocols a `101 Switching Protocols` may negotiate, per (kind, offer).
_NEGOTIABLE: dict[tuple[str, str], frozenset[str]] = {
    ("remotecommand", "ws"): frozenset({"v5.channel.k8s.io"}),
    ("remotecommand", "spdy"): frozenset({"v5.channel.k8s.io", "v4.channel.k8s.io", "v3.channel.k8s.io", "v2.channel.k8s.io", "channel.k8s.io"}),
    ("portforward", "ws"): frozenset({"SPDY/3.1+portforward.k8s.io"}),
    ("portforward", "spdy"): frozenset({"portforward.k8s.io"}),
}
# kubectl `-v=8` structure, both klog formats (client-go >= 1.32 structured
# `"Request"` / `"Response"` blocks, and the older `curl` / `Response Status:` /
# `Request Headers:` / `Response Headers:` lines).
_REQ_NEW_RE = re.compile(r'"Request"\s+verb="?([A-Za-z]+)"?\s+url="([^"]*)"')
_REQ_CURL_RE = re.compile(r"\bcurl -v -X([A-Z]+)\b.*?'([^']*)'")
_REQ_OLD_RE = re.compile(r"\]\s+(GET|POST|PUT|PATCH|DELETE|HEAD) (https?://\S+)\s*$")
_RESP_NEW_RE = re.compile(r'"Response"\s+status="?(\d{3})\b')
_RESP_OLD_RE = re.compile(r"\bResponse Status:\s*(\d{3})\b|\]\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD) https?://\S+ (\d{3}) ")
_REQ_HDRS_RE = re.compile(r"\bRequest Headers:\s*$")
_RESP_HDRS_RE = re.compile(r"\bResponse Headers:\s*$")
_BLOCK_END_RE = re.compile(r"^\s*>(?:\s|$)")
_PROTO_HDR_RE = re.compile(r"(?i)\b(sec-websocket-protocol|x-stream-protocol-version):\s*(.*?)\s*$")
_FORBIDDEN_RE = re.compile(r"(?i)\b403 Forbidden\b|\bis forbidden\b")


def _proto_tokens(value: str) -> list[str]:
    return [t for t in re.split(r"[\s,]+", value) if t]


@dataclasses.dataclass
class StreamAttempt:
    """ONE HTTP request to a streaming subresource URL (`pods/<p>/exec`, `attach`,
    `portforward`) in a kubectl `-v=8` transcript, with ITS OWN answer: the
    protocol header lines of its request block (`offered_ws` / `offered_spdy`)
    and of its response block (`negotiated`), and its response status. A
    response header (`Sec-Websocket-Protocol` / `X-Stream-Protocol-Version`
    echoed by a `101`) is part of the request it answers, never a new request."""

    verb: str
    url: str
    offered_ws: list[str] = dataclasses.field(default_factory=list)
    offered_spdy: list[str] = dataclasses.field(default_factory=list)
    #: True iff a request protocol header matched `kind`'s WebSocket / SPDY offer.
    ws_ok: bool = False
    spdy_ok: bool = False
    status: int | None = None
    #: (header name lowercased, value) of the response's protocol headers.
    negotiated: list[tuple[str, str]] = dataclasses.field(default_factory=list)

    @property
    def offer(self) -> str:
        """`ws` / `spdy` (a recognized offer of the kind), `mixed`, or `` (none recognized)."""
        if self.ws_ok and self.spdy_ok:
            return "mixed"
        return "ws" if self.ws_ok else "spdy" if self.spdy_ok else ""


@dataclasses.dataclass
class StreamRequest:
    """ONE streaming request of a kubectl `-v=8` transcript (one exec / attach /
    port-forward stream as client-go negotiates it): its HTTP attempts (the
    WebSocket offer; after client-go's fallback line, the SPDY request), the
    rejection, and whether the LAST attempt was upgraded (`101`)."""

    ws: bool = False
    rejected: bool = False
    fallback: bool = False
    spdy: bool = False
    upgraded: bool = False
    attempts: list[StreamAttempt] = dataclasses.field(default_factory=list)

    def evidence(self, kind: str) -> dict[str, bool]:
        """`transport_evidence`-shaped evidence of THIS request alone."""
        rc, pf = kind == "remotecommand", kind == "portforward"
        return {
            "ws_remotecommand_v5": self.ws and rc, "ws_portforward": self.ws and pf,
            "spdy_remotecommand": self.spdy and rc, "spdy_portforward": self.spdy and pf,
            "fallback": self.fallback, "ws_rejected": self.rejected,
        }  # fmt: skip

    def negotiation_errors(self, kind: str) -> list[str]:
        """Every attempt offered a recognized protocol of `kind`; the LAST one
        was answered `101 Switching Protocols` negotiating a protocol it offered
        (of its own family); an earlier one (the WebSocket offer before a
        fallback) was never answered anything but `403`."""
        if not self.attempts:
            return [f"{kind}: a client-go fallback line with no streaming request to fall back from"]
        errs = []
        last = len(self.attempts) - 1
        for i, a in enumerate(self.attempts):
            what = f"{a.verb} {a.url or kind}"
            offer = a.offer
            if offer == "mixed":
                errs.append(f"{what}: offered both a WebSocket and an SPDY stream protocol in one request")
            elif not offer:
                offered = a.offered_ws + a.offered_spdy
                errs.append(f"{what}: offered no recognized {kind} stream protocol (offered: {', '.join(offered) or 'none'})")
            if i < last:
                if a.status is not None and a.status != 403:
                    errs.append(f"{what}: answered {a.status} before the fallback (only a 403 Forbidden WebSocket offer may fall back)")
                continue
            if a.status is None:
                errs.append(f"{what}: no response status in kubectl -v=8 (no `101 Switching Protocols`)")
                continue
            if a.status != 101:
                errs.append(f"{what}: answered {a.status}, not `101 Switching Protocols`")
                continue
            if offer not in ("ws", "spdy"):
                continue
            want_hdr = "sec-websocket-protocol" if offer == "ws" else "x-stream-protocol-version"
            got = [v for h, v in a.negotiated if h == want_hdr]
            offered = set(_proto_tokens(" ".join(a.offered_ws if offer == "ws" else a.offered_spdy)))
            allowed = _NEGOTIABLE[(kind, offer)] & offered
            if len(got) != 1:
                errs.append(f"{what}: the 101 response negotiated {len(got)} {want_hdr} value(s) {got}, want exactly one of {sorted(allowed)}")
            elif got[0] not in allowed:
                errs.append(f"{what}: the 101 response negotiated {got[0]!r}, not an offered {kind} protocol {sorted(allowed)}")
            other = [f"{h}: {v}" for h, v in a.negotiated if h != want_hdr]
            if other:
                errs.append(f"{what}: the 101 response of a {offer} request carries the other transport's protocol header {other}")
        return errs


def stream_requests(stderr: str, kind: str) -> list[StreamRequest]:
    """Split a kubectl `-v=8` stderr into its individual streaming requests of
    `kind`, in order. One kubectl may open several (`kubectl cp` into a pod runs
    `test -d` and then `tar`, each its own exec), and each is judged alone, so
    one connection's transport can never certify another's.

    EVERY request line whose URL is a streaming subresource of `kind`
    (`/pods/<p>/exec|attach` or `/pods/<p>/portforward`) is an attempt
    (`StreamAttempt`), whatever protocol it offered (or none). Header lines
    belong to the block they appear in: a request block's protocol headers are
    that attempt's OFFER, a response block's (`"Response" ... headers=<`,
    `Response Headers:`) are what its answer NEGOTIATED -- never a new request
    -- and a response status line is that attempt's status. A non-streaming
    request in between (e.g. `GET pod`) ends the attempt's blocks, so it never
    lends its response to a stream.

    Grouping: an attempt opens a new `StreamRequest`, except an SPDY attempt
    that directly follows client-go's fallback line of `kind` after a
    WebSocket offer (that offer's fallback). A fallback line with no WebSocket
    offer to fall back from is a request of its own (an error)."""
    expect(kind in _KIND_RES, f"unknown kind {kind!r}")
    ws_re, spdy_re, fb_re = _KIND_RES[kind]
    url_re = _KIND_URL_RES[kind]
    events: list[tuple[str, Any]] = []
    cur: StreamAttempt | None = None  # the attempt the current request/response blocks belong to
    section = ""  # "req" / "resp" / "" (outside any header block)

    for line in stderr.splitlines():
        m = _RESP_NEW_RE.search(line) or _RESP_OLD_RE.search(line)
        if m:
            section = "resp"
            code = int(next(g for g in m.groups() if g))
            if cur is not None and cur.status is None:
                cur.status = code
            continue
        m = _REQ_NEW_RE.search(line) or _REQ_CURL_RE.search(line) or _REQ_OLD_RE.search(line)
        if m:
            section, cur = "req", None
            verb, url = m.group(1).upper(), m.group(2)
            if url_re.search(url):
                cur = StreamAttempt(verb, url)
                events.append(("attempt", cur))
            continue
        if _REQ_HDRS_RE.search(line):
            section = "req"
            continue
        if _RESP_HDRS_RE.search(line):
            section = "resp"
            continue
        if _BLOCK_END_RE.match(line):
            section = ""
            continue
        if fb_re.search(line):
            section, cur = "", None
            events.append(("fallback", line))
            continue
        h = _PROTO_HDR_RE.search(line)
        if h is None or cur is None or not section:
            continue
        name, value = h.group(1).lower(), h.group(2)
        if section == "resp":
            cur.negotiated.append((name, value))
        elif name == "sec-websocket-protocol":
            cur.offered_ws.append(value)
            cur.ws_ok = cur.ws_ok or bool(ws_re.search(line))
        else:
            cur.offered_spdy.append(value)
            cur.spdy_ok = cur.spdy_ok or bool(spdy_re.search(line))

    out: list[StreamRequest] = []
    req: StreamRequest | None = None
    fallback_text: dict[int, str] = {}
    for ev, val in events:
        if ev == "fallback":
            if req is not None and len(req.attempts) == 1 and req.attempts[0].offer == "ws" and not req.fallback:
                req.fallback = True
                fallback_text[id(req)] = val
            else:
                req = StreamRequest(fallback=True)
                out.append(req)
            continue
        if req is not None and req.fallback and len(req.attempts) == 1 and req.attempts[0].offer == "ws" and val.offer == "spdy":
            req.attempts.append(val)
        else:
            req = StreamRequest(attempts=[val])
            out.append(req)
    for r in out:
        r.ws = any(a.offer == "ws" for a in r.attempts)
        r.spdy = any(a.offer == "spdy" for a in r.attempts)
        first = r.attempts[0] if r.attempts else None
        r.rejected = bool(
            first is not None and first.offer == "ws" and r.fallback
            and (first.status == 403 or (first.status is None and _FORBIDDEN_RE.search(fallback_text.get(id(r), ""))))
        )  # fmt: skip
        r.upgraded = bool(r.attempts) and r.attempts[-1].status == 101
    return out


def connection_errors(what: str, transport: str, kind: str, stderr: str, *, via_fallback: bool = False) -> list[str]:
    """`transport_errors` AND `StreamRequest.negotiation_errors` of EVERY
    streaming request in ONE kubectl's `-v=8` stderr, labelled `what`
    (`stream_requests`): each request must show the expected transport /
    fallback and its own `101` negotiation on its own, so neither one probe
    nor one request of a multi-request command (`kubectl cp`: `test -d` +
    `tar`) can certify another, and a request answered `400` (or offering
    an unrecognized protocol) is never skipped. No streaming request at all
    is an error."""
    reqs = stream_requests(stderr, kind)
    if not reqs:
        errs = transport_errors(transport, kind, StreamRequest().evidence(kind), via_fallback=via_fallback)
        return [f"{what}: {e}" for e in errs or [f"{kind}: kubectl -v=8 shows no streaming request"]]
    errs = []
    for i, r in enumerate(reqs):
        tag = f"{what}" if len(reqs) == 1 else f"{what} (streaming request {i + 1}/{len(reqs)})"
        errs += [f"{tag}: {e}" for e in transport_errors(transport, kind, r.evidence(kind), via_fallback=via_fallback)]
        errs += [f"{tag}: {e}" for e in r.negotiation_errors(kind)]
    return errs


def spdy_leg_available(slot: str) -> bool:
    """kubectl `slot` still honors the SPDY opt-out env var."""
    return slot not in SPDY_OPT_OUT_REMOVED


def spdy_via_fallback(slot: str, transport: str | None) -> bool:
    """The SPDY leg of `slot` must be forced through the create-only RBAC fallback."""
    return transport == "spdy" and not spdy_leg_available(slot)


def spdy_fallback_rbac(ns: str, subresources: Sequence[str], read: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Role + RoleBinding for `SPDY_FALLBACK_USER` in `ns`: `read` rules plus ONLY
    `create` (never `get`) on each streaming subresource, so the WebSocket `GET`
    upgrade is forbidden and the SPDY `POST` is allowed."""
    rules = [*read, {"apiGroups": [""], "resources": list(subresources), "verbs": ["create"]}]
    return [
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
         "metadata": {"name": SPDY_FALLBACK_ROLE, "namespace": ns}, "rules": rules},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
         "metadata": {"name": SPDY_FALLBACK_ROLE, "namespace": ns},
         "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": SPDY_FALLBACK_USER}],
         "roleRef": {"kind": "Role", "apiGroup": "rbac.authorization.k8s.io", "name": SPDY_FALLBACK_ROLE}},
    ]  # fmt: skip


def can_i_args(verb: str, resource_sub: str, ns: str, user: str) -> list[str]:
    """`kubectl auth can-i` argv for `<resource>/<subresource>` (e.g. `pods/exec`).

    The subresource MUST go through `--subresource=`: upstream kubectl parses a
    `pods/exec` positional as resource `pods` NAMED `exec` (an access review of
    `resource=pods, name=exec, subresource=""`), which says nothing about the
    `pods/exec` subresource the streaming verbs are authorized against."""
    resource, sep, sub = resource_sub.partition("/")
    expect(bool(resource) and bool(sep) and bool(sub) and "/" not in sub, f"not a <resource>/<subresource>: {resource_sub!r}")
    return ["auth", "can-i", verb, resource, f"--subresource={sub}", "-n", ns, f"--as={user}"]


def ensure_spdy_fallback_rbac(k: Kubectl, ns: str, subresources: Sequence[str], read: Sequence[dict[str, Any]], timeout: float = 60.0) -> None:
    """Apply `spdy_fallback_rbac` and wait until the authorizer answers exactly
    `create: yes`, `get: no` for every subresource (as the fallback user),
    asked with `--subresource=` (`can_i_args`)."""
    for obj in spdy_fallback_rbac(ns, subresources, read):
        k.apply(obj)

    def settled() -> bool:
        # `kubectl auth can-i` exits 0 for `yes` and 1 for `no`. Only a COMPLETE
        # capture with exactly that status counts: an `rc=125` (cut-off capture)
        # or a timeout printing `no` is never an authorization denial.
        for sub in subresources:
            yes = k.run(*can_i_args("create", sub, ns, SPDY_FALLBACK_USER), timeout=10)
            no = k.run(*can_i_args("get", sub, ns, SPDY_FALLBACK_USER), timeout=10)
            if not (yes.complete and no.complete):
                return False
            if (yes.rc, yes.stdout.strip()) != (0, "yes") or (no.rc, no.stdout.strip()) != (1, "no"):
                return False
        return True

    wait_until(f"create-only RBAC for {SPDY_FALLBACK_USER} in {ns}", settled, timeout)


def spdy_opt_out_errors(slot: str, kind: str, ev: dict[str, bool]) -> list[str]:
    """For a slot in SPDY_OPT_OUT_REMOVED: kubectl, told to use SPDY, must still
    have offered WebSocket first (otherwise the table is stale)."""
    ws = ev["ws_remotecommand_v5"] if kind == "remotecommand" else ev["ws_portforward"]
    if ws:
        return []
    return [f"kubectl {slot} honored the SPDY opt-out for {kind}: remove {slot!r} from SPDY_OPT_OUT_REMOVED so the SPDY leg runs"]


def transport_errors(transport: str, kind: str, ev: dict[str, bool], *, via_fallback: bool = False) -> list[str]:
    """`kind` is `remotecommand` (exec/attach/cp) or `portforward`.

    WebSocket: the WebSocket upgrade was offered AND no SPDY request followed
    (a client-go fallback to SPDY would silently hide a broken WebSocket path).
    SPDY: an SPDY stream protocol was requested and no WebSocket one.
    SPDY `via_fallback` (a kubectl without the opt-out, `spdy_via_fallback`):
    the WebSocket upgrade was offered AND rejected (403), client-go fell back,
    and the SPDY stream protocol was then requested."""
    expect(kind in ("remotecommand", "portforward"), f"unknown kind {kind!r}")
    ws = ev["ws_remotecommand_v5"] if kind == "remotecommand" else ev["ws_portforward"]
    spdy = ev["spdy_remotecommand"] if kind == "remotecommand" else ev["spdy_portforward"]
    errs = []
    if transport == "spdy" and via_fallback:
        if not ws:
            errs.append(f"{kind}: kubectl -v=8 shows no WebSocket attempt before the SPDY fallback")
        if not ev.get("ws_rejected"):
            errs.append(f"{kind}: the WebSocket upgrade was not rejected (no 403 Forbidden): the create-only RBAC fallback was not exercised")
        if not ev["fallback"]:
            errs.append(f"{kind}: kubectl reports no fallback from WebSocket to SPDY")
        if not spdy:
            errs.append(f"{kind}: kubectl -v=8 shows no SPDY stream protocol request after the fallback")
    elif transport == "websocket":
        if not ws:
            errs.append(f"{kind}: kubectl -v=8 shows no WebSocket upgrade request")
        if spdy:
            errs.append(f"{kind}: kubectl sent an SPDY request on the WebSocket leg (fallback)")
        if ev["fallback"]:
            errs.append(f"{kind}: kubectl reports a fallback from WebSocket to SPDY")
    elif transport == "spdy":
        if not spdy:
            errs.append(f"{kind}: kubectl -v=8 shows no SPDY stream protocol request")
        if ws:
            errs.append(f"{kind}: kubectl offered WebSocket although it was disabled (a kubectl without the opt-out belongs in SPDY_OPT_OUT_REMOVED)")
    else:
        errs.append(f"unknown transport {transport!r}")
    return errs


# -- PTY ---------------------------------------------------------------------


def set_winsize(fd: int, rows: int, cols: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


class PtyResult(tuple):
    """`run_pty`'s `(rc, tty output, stderr)` -- unpacks as that 3-tuple --
    plus the capture state: `exit_rc` (the child's own status), `pty_complete`
    / `stderr_complete` (the PTY master / stderr pipe reached EOF within the
    bounded drain). `rc` is RC_CAPTURE_INCOMPLETE whenever a stream was cut
    off, so a truncated capture never counts as evidence."""

    exit_rc: int
    pty_complete: bool
    stderr_complete: bool

    def __new__(cls, rc: int, out: str, err: str, exit_rc: int, pty_complete: bool, stderr_complete: bool) -> PtyResult:
        self = super().__new__(cls, (rc, out, err))
        self.exit_rc, self.pty_complete, self.stderr_complete = exit_rc, pty_complete, stderr_complete
        return self

    @property
    def rc(self) -> int:
        return self[0]

    @property
    def complete(self) -> bool:
        return self.pty_complete and self.stderr_complete


def run_pty(
    argv: list[str],
    env: dict[str, str],
    cwd: pathlib.Path,
    size: tuple[int, int],
    steps: Sequence[tuple[Any, ...]] = (),
    timeout: float = 60.0,
) -> PtyResult:
    """Run `argv` on a real PTY (session leader, controlling terminal) with
    `size`. `steps`: ("expect", regex, timeout) | ("send", bytes) |
    ("resize", rows, cols). Returns `PtyResult` (rc, tty output with CRLF ->
    LF, stderr); rc 124 on timeout, RC_CAPTURE_INCOMPLETE (the child's status
    kept in `exit_rc`) when the PTY or stderr did not reach EOF within
    `PIPE_DRAIN_S` of the exit (a descendant still holding it: the transcript
    may be cut off); a failed "expect" raises GateError."""
    import pty

    master, slave = pty.openpty()
    set_winsize(slave, *size)
    out = bytearray()
    err = bytearray()
    p: subprocess.Popen[Any] | None = None
    try:
        with deferred_signals():
            p = subprocess.Popen(
                argv, stdin=slave, stdout=slave, stderr=subprocess.PIPE, env=env, cwd=cwd,
                start_new_session=True, preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
            )  # fmt: skip
            register_child(p)
        os.close(slave)
        slave = -1
        errfd = p.stderr.fileno() if p.stderr else -1
        open_fds = {master, errfd}

        def pump(wait: float) -> None:
            r, _, _ = select.select([f for f in open_fds if f >= 0], [], [], wait)
            for f in r:
                try:
                    chunk = os.read(f, 65536)
                except OSError:
                    chunk = b""
                if chunk:
                    (out if f == master else err).extend(chunk)
                else:
                    open_fds.discard(f)

        deadline = time.monotonic() + timeout
        for step in steps:
            if step[0] == "expect":
                rx = re.compile(step[1])
                until = min(deadline, time.monotonic() + float(step[2]))
                while not rx.search(out.decode("utf-8", "replace").replace("\r\n", "\n")):
                    if time.monotonic() > until or (peek_exit(p) is not None and master not in open_fds):
                        raise GateError(f"pty: did not see {step[1]!r}: out={bytes(out)[-500:]!r} err={strip_klog(err.decode('utf-8', 'replace'))[-500:]!r}")
                    pump(0.05)
            elif step[0] == "send":
                os.write(master, step[1])
            elif step[0] == "resize":
                set_winsize(master, int(step[1]), int(step[2]))
            else:
                raise GateError(f"pty: unknown step {step!r}")
        # Liveness never reaps (`peek_exit`): `stop_group` below signals the
        # whole group while the exited leader still pins its PGID.
        while time.monotonic() < deadline:
            pump(0.05)
            if peek_exit(p) is not None:
                end = time.monotonic() + PIPE_DRAIN_S
                while open_fds - {-1} and time.monotonic() < end:
                    pump(0.05)
                break
        status = peek_exit(p)
        rc = status if status is not None else 124
        pty_complete, stderr_complete = master not in open_fds, errfd < 0 or errfd not in open_fds
    finally:
        if p is not None:
            stop_group(p, signal.SIGKILL, grace=1.0)
            if p.stderr is not None:
                p.stderr.close()
        if slave >= 0:
            os.close(slave)
        os.close(master)
    exit_rc = rc
    if rc != 124 and not (pty_complete and stderr_complete):
        rc = RC_CAPTURE_INCOMPLETE
    return PtyResult(rc, out.decode("utf-8", "replace").replace("\r\n", "\n"), err.decode("utf-8", "replace"), exit_rc, pty_complete, stderr_complete)


# ---------------------------------------------------------------------------
# The release server
# ---------------------------------------------------------------------------


class ReleaseServer:
    """The shipped `rustkube-server-single` as a child process group."""

    def __init__(self, argv: list[str], data_dir: pathlib.Path, log_path: pathlib.Path) -> None:
        self.argv = argv
        self.data_dir = data_dir
        self.kubeconfig = data_dir / "admin.kubeconfig"
        self.log_path = log_path
        self.proc: subprocess.Popen[Any] | None = None
        self.stop_info: dict[str, Any] | None = None

    def start(self) -> None:
        # A SIGINT/SIGTERM arriving during Popen is held until `self.proc` is
        # assigned, so `stop()` always sees (and stops) the spawned server.
        with open(self.log_path, "wb") as fh, deferred_signals():
            self.proc = spawn(self.argv, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)

    def alive(self) -> bool:
        # Never reaps: `stop()` scans the server's group/session while the
        # exited leader still pins its PID.
        return self.proc is not None and peek_exit(self.proc) is None

    def tail(self, n: int = 4000) -> str:
        try:
            return self.log_path.read_text(encoding="utf-8", errors="replace")[-n:]
        except OSError:
            return ""

    def wait_ready(self, k: Kubectl, timeout: float | None = None) -> None:
        timeout = STARTUP_TIMEOUT_S if timeout is None else timeout
        deadline = time.monotonic() + timeout
        while True:
            expect(self.alive(), f"{SERVER_BIN} exited early (rc={peek_exit(self.proc) if self.proc else None}):\n{self.tail()}")
            if self.kubeconfig.is_file() and self.kubeconfig.stat().st_size:
                r = k.run("get", "--raw", "/readyz", timeout=10)
                if r.rc == 0 and r.stdout.strip() == "ok":
                    return
            expect(time.monotonic() < deadline, f"{SERVER_BIN} not ready after {timeout:.0f}s:\n{self.tail()}")
            time.sleep(0.25)

    def stop(self, term_timeout: float | None = None) -> dict[str, Any]:
        """SIGTERM the server's group and wait; then, while the exited leader is
        still an unreaped zombie (its PID = PGID = SID cannot be reused),
        RECORD every surviving member of its process group / session, and
        only then SIGKILL them (corrective) and reap. Idempotent."""
        term_timeout = SERVER_TERM_TIMEOUT_S if term_timeout is None else term_timeout
        p = self.proc
        if p is None:
            return {"how": "not-started", "rc": None, "survivors": []}
        if self.stop_info is not None:
            return self.stop_info
        if p.returncode is not None:  # reaped elsewhere: membership can no longer be proven
            unregister_child(p)
            self.stop_info = {"how": "exited-early", "rc": p.returncode, "survivors": [], "unscanned": True}
            return self.stop_info
        if peek_exit(p) is not None:
            how = "exited-early"
        else:
            kill_group(p, signal.SIGTERM)
            if wait_exit_nowait(p, term_timeout) is not None:
                how = "sigterm"
            else:
                kill_group(p, signal.SIGKILL)
                wait_exit_nowait(p, 10.0)
                how = "sigkill"
        survivors = []
        if peek_exit(p) is not None:  # leader exited, still unreaped
            survivors = [(q.pid, q.cmdline[:160]) for q in group_members(read_procs(), p.pid)]
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(p.pid, signal.SIGKILL)  # corrective, after the survivors are on record
        with contextlib.suppress(subprocess.TimeoutExpired):
            p.wait(timeout=10)
        unregister_child(p)
        self.stop_info = {"how": how, "rc": p.returncode, "survivors": survivors}
        return self.stop_info


def group_members(procs: Iterable[ProcInfo], leader: int) -> list[ProcInfo]:
    """Live processes (not the leader, not zombies) in `leader`'s process group or session."""
    return [q for q in procs if q.pid != leader and q.state not in ("Z", "X") and leader in (q.pgid, q.sid)]


def server_stop_errors(info: dict[str, Any]) -> list[str]:
    errs = []
    if not (info.get("how") == "sigterm" and info.get("rc") == 0):
        errs.append(f"{SERVER_BIN} did not shut down cleanly on SIGTERM: {info}")
    if info.get("survivors"):
        errs.append(f"{len(info['survivors'])} process(es) of the server's process group/session outlived it: {info['survivors'][:5]}")
    return errs


# ---------------------------------------------------------------------------
# Raw upgrade probes (WebSocket v5 / SPDY/3.1) against the API server
# ---------------------------------------------------------------------------

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ws_accept(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()


@dataclasses.dataclass
class Endpoint:
    """How to reach the API server: host, port and an optional TLS context."""

    host: str
    port: int
    tls: ssl.SSLContext | None = None

    def connect(self, timeout: float = 15.0) -> socket.socket:
        s = socket.create_connection((self.host, self.port), timeout=timeout)
        if self.tls is not None:
            s = self.tls.wrap_socket(s, server_hostname=self.host)
        return s


def endpoint_from_kubeconfig(k: Kubectl, secret_dir: pathlib.Path) -> Endpoint:
    """API endpoint + mTLS client context from `kubectl config view --raw`."""
    cfg = json.loads(k.ok("config", "view", "--raw", "--minify", "-o", "json").stdout)
    cluster = cfg["clusters"][0]["cluster"]
    user = cfg["users"][0]["user"]
    m = re.match(r"^https://(\[[^\]]+\]|[^:/]+):(\d+)/?$", cluster["server"])
    expect(m is not None, f"unexpected server URL {cluster['server']!r}")
    secret_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    def material(data_key: str, path_key: str, name: str, src: dict[str, Any]) -> str:
        if src.get(data_key):
            p = secret_dir / name
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(base64.b64decode(src[data_key]))
            return str(p)
        expect(src.get(path_key), f"kubeconfig lacks {data_key}/{path_key}")
        return str(src[path_key])

    ctx = ssl.create_default_context(cafile=material("certificate-authority-data", "certificate-authority", "ca.pem", cluster))
    ctx.load_cert_chain(
        material("client-certificate-data", "client-certificate", "client.pem", user),
        material("client-key-data", "client-key", "client-key.pem", user),
    )
    ctx.set_alpn_protocols(["http/1.1"])
    host = m.group(1).strip("[]")
    return Endpoint(host, int(m.group(2)), ctx)


def read_http_head(s: socket.socket, limit: int = 65536) -> tuple[int, dict[str, list[str]], bytes]:
    """(status, lower-cased headers, bytes already read past the head)."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise GateError(f"connection closed before a complete HTTP response head: {buf[:300]!r}")
        buf += chunk
        if len(buf) > limit:
            raise GateError("HTTP response head too large")
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    m = re.match(r"^HTTP/1\.[01] (\d{3})", lines[0])
    if m is None:
        raise GateError(f"malformed status line {lines[0]!r}")
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers.setdefault(name.strip().lower(), []).append(value.strip())
    return int(m.group(1)), headers, rest


def _hdr(headers: dict[str, list[str]], name: str) -> str:
    return ", ".join(headers.get(name.lower(), []))


def ws_frame(opcode: int, payload: bytes, fin: bool = True) -> bytes:
    """A masked client frame."""
    mask = os.urandom(4)
    head = bytes([(0x80 if fin else 0) | opcode])
    n = len(payload)
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + struct.pack("!H", n)
    else:
        head += bytes([0x80 | 127]) + struct.pack("!Q", n)
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def ws_read_messages(s: socket.socket, pre: bytes, deadline: float) -> list[tuple[int, bytes]]:
    """Server messages (opcode, payload) until a close frame or EOF; fragments
    are reassembled; a masked server frame or a protocol error raises."""
    buf = bytearray(pre)
    msgs: list[tuple[int, bytes]] = []
    frag_op: int | None = None
    frag = bytearray()

    def need(n: int) -> bool:
        while len(buf) < n:
            s.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                chunk = s.recv(65536)
            except (socket.timeout, TimeoutError):
                raise GateError("websocket: timed out waiting for frames") from None
            if not chunk:
                return False
            buf.extend(chunk)
        return True

    while True:
        if not need(2):
            return msgs
        b0, b1 = buf[0], buf[1]
        if b1 & 0x80:
            raise GateError("websocket: server frame is masked")
        if b0 & 0x70:
            raise GateError("websocket: reserved bits set")
        n = b1 & 0x7F
        off = 2
        if n == 126:
            if not need(4):
                return msgs
            n, off = struct.unpack("!H", bytes(buf[2:4]))[0], 4
        elif n == 127:
            if not need(10):
                return msgs
            n, off = struct.unpack("!Q", bytes(buf[2:10]))[0], 10
        if not need(off + n):
            raise GateError("websocket: truncated frame")
        payload = bytes(buf[off : off + n])
        del buf[: off + n]
        fin, op = bool(b0 & 0x80), b0 & 0x0F
        if op == 0:
            if frag_op is None:
                raise GateError("websocket: continuation without a start frame")
            frag.extend(payload)
            if fin:
                msgs.append((frag_op, bytes(frag)))
                frag_op, frag = None, bytearray()
        elif op in (1, 2):
            if frag_op is not None:
                raise GateError("websocket: new data frame inside a fragmented message")
            if fin:
                msgs.append((op, payload))
            else:
                frag_op, frag = op, bytearray(payload)
        elif op == 8:
            msgs.append((8, payload))
            return msgs
        elif op in (9, 10):
            continue
        else:
            raise GateError(f"websocket: unknown opcode {op}")


def ws_upgrade(ep: Endpoint, path: str, protocols: Sequence[str]) -> tuple[socket.socket, int, dict[str, list[str]], bytes, str]:
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET {path} HTTP/1.1\r\nHost: {ep.host}:{ep.port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Protocol: {', '.join(protocols)}\r\n\r\n"
    )
    s = ep.connect()
    s.sendall(req.encode())
    status, headers, rest = read_http_head(s)
    return s, status, headers, rest, key


def ws_handshake_errors(status: int, headers: dict[str, list[str]], key: str, want_protocol: str) -> list[str]:
    errs = []
    if status != 101:
        errs.append(f"websocket: expected 101 Switching Protocols, got {status}")
        return errs
    if _hdr(headers, "upgrade").lower() != "websocket":
        errs.append(f"websocket: Upgrade header {_hdr(headers, 'upgrade')!r}")
    if _hdr(headers, "sec-websocket-accept") != ws_accept(key):
        errs.append("websocket: wrong Sec-WebSocket-Accept")
    if _hdr(headers, "sec-websocket-protocol") != want_protocol:
        errs.append(f"websocket: negotiated {_hdr(headers, 'sec-websocket-protocol')!r}, want {want_protocol!r}")
    return errs


def exec_status_errors(status_json: bytes | None, want_exit: int) -> list[str]:
    """The v5 error-channel Status of a finished exec against `want_exit`."""
    if status_json is None:
        return ["websocket exec: no status on the error channel (3)"]
    try:
        st = json.loads(status_json)
    except ValueError:
        return [f"websocket exec: status is not JSON: {status_json[:200]!r}"]
    if want_exit == 0:
        return [] if st.get("status") == "Success" else [f"websocket exec: expected Success, got {st}"]
    causes = (st.get("details") or {}).get("causes") or []
    codes = [c.get("message") for c in causes if c.get("reason") == "ExitCode"]
    if st.get("status") != "Failure" or st.get("reason") != "NonZeroExitCode" or codes != [str(want_exit)]:
        return [f"websocket exec: expected NonZeroExitCode {want_exit}, got {st}"]
    return []


def probe_ws_exec(ep: Endpoint, path: str, want_stdout: bytes, want_exit: int, timeout: float = 30.0) -> list[str]:
    """WebSocket `v5.channel.k8s.io` exec: handshake, stdout channel, status."""
    s, status, headers, rest, key = ws_upgrade(ep, path, ["v5.channel.k8s.io", "v4.channel.k8s.io"])
    with s:
        errs = ws_handshake_errors(status, headers, key, "v5.channel.k8s.io")
        if errs:
            return errs
        msgs = ws_read_messages(s, rest, time.monotonic() + timeout)
        with contextlib.suppress(OSError):
            s.sendall(ws_frame(8, struct.pack("!H", 1000)))
    stdout = bytearray()
    status_json: bytes | None = None
    for op, payload in msgs:
        if op == 8:
            continue
        if op != 2 or not payload:
            return [f"websocket exec: unexpected message op={op} payload={payload[:60]!r}"]
        ch, data = payload[0], payload[1:]
        if ch == 1:
            stdout.extend(data)
        elif ch == 3:
            if data:
                status_json = data
        elif ch == 2:
            continue
        else:
            return [f"websocket exec: data on unexpected channel {ch}"]
    errs = []
    if bytes(stdout) != want_stdout:
        errs.append(f"websocket exec: stdout {bytes(stdout)[:200]!r}, want {want_stdout[:200]!r}")
    errs += exec_status_errors(status_json, want_exit)
    return errs


def probe_ws_handshake(ep: Endpoint, path: str, protocols: Sequence[str], want_protocol: str) -> list[str]:
    s, status, headers, _rest, key = ws_upgrade(ep, path, protocols)
    with s:
        errs = ws_handshake_errors(status, headers, key, want_protocol)
        with contextlib.suppress(OSError):
            s.sendall(ws_frame(8, struct.pack("!H", 1000)))
    return errs


def probe_spdy(ep: Endpoint, path: str, protocols: Sequence[str], want_protocol: str) -> list[str]:
    """SPDY/3.1 upgrade handshake (POST, X-Stream-Protocol-Version)."""
    req = (
        f"POST {path} HTTP/1.1\r\nHost: {ep.host}:{ep.port}\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n"
        + "".join(f"X-Stream-Protocol-Version: {p}\r\n" for p in protocols)
        + "Content-Length: 0\r\n\r\n"
    )
    with ep.connect() as s:
        s.sendall(req.encode())
        status, headers, _rest = read_http_head(s)
    errs = []
    if status != 101:
        return [f"spdy: expected 101 Switching Protocols, got {status}"]
    if _hdr(headers, "upgrade").lower() != "spdy/3.1":
        errs.append(f"spdy: Upgrade header {_hdr(headers, 'upgrade')!r}")
    if _hdr(headers, "x-stream-protocol-version") != want_protocol:
        errs.append(f"spdy: negotiated {_hdr(headers, 'x-stream-protocol-version')!r}, want {want_protocol!r}")
    return errs


def http_get(host: str, port: int, path: str, timeout: float = 15.0) -> tuple[int, bytes]:
    """Plain HTTP/1.1 GET (port-forward / kubectl proxy endpoints)."""
    import http.client

    c = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        c.request("GET", path, headers={"Connection": "close"})
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def tcp_echo(host: str, port: int, payload: bytes, timeout: float = 30.0) -> bytes:
    """Send `payload`, half-close, read until EOF."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        t = threading.Thread(target=lambda: (s.sendall(payload), s.shutdown(socket.SHUT_WR)), daemon=True)
        start_signal_blocked(t)
        got = bytearray()
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            got.extend(chunk)
        t.join(timeout=timeout)
    return bytes(got)


# ---------------------------------------------------------------------------
# Results + verdict
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class CheckResult:
    name: str
    status: str
    detail: str
    seconds: float = 0.0


class Gate:
    """Requirement bookkeeping. `real_only` requirements are NOT run in
    fake-runtime mode and recorded NOT-VERIFIED (never PASS)."""

    def __init__(self, name: str, mode: str) -> None:
        self.name, self.mode = name, mode
        self.results: list[CheckResult] = []

    def check(self, name: str, fn: Callable[[], str], *, real_only: bool = False, why: str = "") -> bool:
        if real_only and self.mode != MODE_REAL:
            self.results.append(CheckResult(name, NOT_VERIFIED, why or "needs real containers (--node-local)"))
            print(f"  [{NOT_VERIFIED}] {name}: {why or 'needs real containers (--node-local)'}", flush=True)
            return True
        t0 = time.monotonic()
        try:
            detail = fn() or ""
            status = PASS
        except GateError as exc:
            detail, status = str(exc), FAIL
        except Exception as exc:  # noqa: BLE001 - a harness/environment error is a FAIL, never a crash or a PASS
            detail, status = f"{type(exc).__name__}: {exc}", FAIL
        secs = time.monotonic() - t0
        self.results.append(CheckResult(name, status, detail, secs))
        print(f"  [{status}] {name} ({secs:.1f}s): {detail[:2000]}", flush=True)
        return status == PASS

    def na(self, name: str, why: str) -> None:
        """A requirement that cannot apply to this client (never counted as PASS)."""
        self.results.append(CheckResult(name, NOT_APPLICABLE, why))
        print(f"  [{NOT_APPLICABLE}] {name}: {why}", flush=True)

    def fail(self, name: str, detail: str) -> None:
        self.results.append(CheckResult(name, FAIL, detail))
        print(f"  [{FAIL}] {name}: {detail[:2000]}", flush=True)

    def counts(self) -> dict[str, int]:
        c = {PASS: 0, FAIL: 0, NOT_VERIFIED: 0, NOT_APPLICABLE: 0}
        for r in self.results:
            c[r.status] += 1
        return c


#: Statuses a required row may end with without failing the inventory (a FAIL
#: row fails the verdict on its own). `real_only` rows are NOT-VERIFIED in
#: fake-runtime mode; N/A is allowed ONLY for explicitly allowlisted rows.
ROW_PASS: frozenset[str] = frozenset({PASS})
ROW_REAL_ONLY: frozenset[str] = frozenset({PASS, NOT_VERIFIED})
ROW_NA_ONLY: frozenset[str] = frozenset({NOT_APPLICABLE})

RequiredRows = dict[str, frozenset[str]]


def inventory_errors(results: Sequence[CheckResult], required: RequiredRows) -> list[str]:
    """Every required row present exactly once, no row outside the inventory,
    and no row ending in a status its allowlist does not name."""
    errs = []
    seen: dict[str, int] = {}
    for r in results:
        seen[r.name] = seen.get(r.name, 0) + 1
    for name in required:
        if name not in seen:
            errs.append(f"required row missing: {name!r}")
    for name, n in seen.items():
        if n != 1:
            errs.append(f"row {name!r} recorded {n} times (want exactly once)")
        if name not in required:
            errs.append(f"row {name!r} is not in the required inventory")
    for r in results:
        allowed = required.get(r.name)
        if allowed is not None and r.status != FAIL and r.status not in allowed:
            errs.append(f"row {r.name!r} is {r.status}, allowed: {sorted(allowed)}")
    return errs


def is_full_matrix(slots: Sequence[str]) -> bool:
    """The run covered exactly the milestone's pinned kubectl matrix."""
    return sorted(slots) == sorted(REQUIRED_KUBECTL_SLOTS) and len(slots) == len(REQUIRED_KUBECTL_SLOTS)


def verdict(mode: str, results: Sequence[CheckResult], teardown_failures: Sequence[str], *, required: RequiredRows, full_matrix: bool) -> str:
    """PASS only in --node-local mode, for the FULL pinned kubectl matrix, with
    the complete required-row inventory (each row exactly once) passed, N/A
    only on allowlisted rows, and a clean teardown. The same over a partial
    `--kubectl` matrix is PARTIAL-PASS; fake-runtime is at best PREFLIGHT-PASS.
    Only PASS counts for the gate."""
    if not results or not required or teardown_failures or any(r.status == FAIL for r in results):
        return VERDICT_FAIL
    if inventory_errors(results, required):
        return VERDICT_FAIL
    if any(r.status not in (PASS, NOT_VERIFIED, NOT_APPLICABLE) for r in results):
        return VERDICT_FAIL
    if not any(r.status == PASS for r in results):
        return VERDICT_FAIL
    if mode != MODE_REAL:
        return VERDICT_PREFLIGHT
    if any(r.status not in (PASS, NOT_APPLICABLE) for r in results):
        return VERDICT_FAIL
    return VERDICT_PASS if full_matrix else VERDICT_PARTIAL


def counts_for_gate(final: str) -> bool:
    return final == VERDICT_PASS


def summary_line(gate: str, counts: dict[str, int], secs: float, versions: Sequence[str], mode: str, final: str) -> str:
    return (
        f"==> [{gate}] summary: {counts.get(PASS, 0)} passed, {counts.get(FAIL, 0)} failed ({secs:.1f}s) "
        f"[{', '.join(versions)}] [server={SERVER_BIN} mode={mode} not-verified={counts.get(NOT_VERIFIED, 0)} "
        f"n/a={counts.get(NOT_APPLICABLE, 0)} verdict={final} counts-for-gate={'yes' if counts_for_gate(final) else 'no'}]"
    )


def transport_rows(slot: str, reqs: Sequence[tuple[str, bool]]) -> RequiredRows:
    """Required rows of one kubectl slot for per-transport requirements
    `(name, real_only)`: `[<slot>/<transport>] <name>`, on BOTH transports for
    EVERY slot (no N/A: a kubectl without the SPDY opt-out drives its SPDY leg
    through the forced create-only RBAC fallback, `spdy_via_fallback`). Such a
    slot additionally has `[<slot>/spdy] spdy-opt-out-removed` (must PASS)."""
    rows: RequiredRows = {}
    for t in TRANSPORTS:
        if t == "spdy" and not spdy_leg_available(slot):
            rows[f"[{slot}/spdy] spdy-opt-out-removed"] = ROW_PASS
        rows.update({f"[{slot}/{t}] {name}": ROW_REAL_ONLY if real_only else ROW_PASS for name, real_only in reqs})
    return rows


# ---------------------------------------------------------------------------
# Teardown verification (pure parts are unit-tested)
# ---------------------------------------------------------------------------


def run_teardown(steps: Sequence[tuple[str, Callable[[], str | None]]]) -> list[str]:
    """Run EVERY step (a failing step never skips a later one); returns failures."""
    failures = []
    for name, fn in steps:
        try:
            problem = fn()
        except Exception as exc:  # noqa: BLE001 - teardown must continue
            problem = f"{type(exc).__name__}: {exc}"
        if problem:
            failures.append(f"{name}: {problem}")
    return failures


_OCTAL_ESC_RE = re.compile(rb"\\([0-7]{3})")


def unescape_mount_field(field: bytes) -> bytes:
    """Undo the kernel's `\\ooo` octal escaping (space, tab, newline, backslash) on raw bytes."""
    return _OCTAL_ESC_RE.sub(lambda m: bytes([int(m.group(1), 8) & 0xFF]), field)


def _records(raw: bytes, source: str) -> list[list[bytes]]:
    """Records split ONLY on b"\\n" and fields ONLY on b" " (never Unicode
    `splitlines()` / `split()`, which also break on U+2028 / NBSP / \\x0b ...)."""
    if not isinstance(raw, bytes):
        raise GateError(f"{source}: expected raw bytes, got {type(raw).__name__}")
    if raw and not raw.endswith(b"\n"):
        raise GateError(f"{source}: truncated (no trailing newline)")
    recs = raw.split(b"\n")[:-1] if raw else []
    out = []
    for i, rec in enumerate(recs):
        fields = rec.split(b" ")
        if not rec or any(not f for f in fields):
            raise GateError(f"{source}: malformed record #{i}: {rec[:200]!r}")
        out.append(fields)
    return out


def parse_mountinfo(raw: bytes) -> list[bytes]:
    """Mount points (unescaped bytes) of `/proc/self/mountinfo`; fails closed."""
    out = []
    for i, f in enumerate(_records(raw, "mountinfo")):
        try:
            sep = f.index(b"-", 6)
        except ValueError:
            raise GateError(f"mountinfo: record #{i} has no ' - ' separator: {b' '.join(f)[:200]!r}") from None
        if sep + 3 > len(f) or not f[0].isdigit() or not f[1].isdigit() or not f[4].startswith(b"/"):
            raise GateError(f"mountinfo: malformed record #{i}: {b' '.join(f)[:200]!r}")
        out.append(unescape_mount_field(f[4]))
    return out


def parse_proc_mounts(raw: bytes) -> list[bytes]:
    """Mount points (unescaped bytes) of `/proc/self/mounts`; fails closed."""
    out = []
    for i, f in enumerate(_records(raw, "mounts")):
        if len(f) != 6 or not f[1].startswith(b"/"):
            raise GateError(f"mounts: malformed record #{i}: {b' '.join(f)[:200]!r}")
        out.append(unescape_mount_field(f[1]))
    return out


def canonical_root(root: pathlib.Path | str | bytes) -> bytes:
    r = os.path.realpath(os.fsencode(root))
    return r.rstrip(b"/") or b"/"


def mounts_beneath(roots: Iterable[pathlib.Path | str | bytes], mountinfo: bytes, mounts: bytes | None = None) -> list[str]:
    """Mount points at or beneath any of `roots` (canonicalized bytes), from raw
    `/proc/self/mountinfo` (+ `/proc/self/mounts`) bytes; deepest first.
    Returned as `os.fsdecode` strings (round-trip with `os.fsencode`)."""
    rs = [canonical_root(r) for r in roots]
    points = parse_mountinfo(mountinfo) + (parse_proc_mounts(mounts) if mounts is not None else [])
    found = {mp for mp in points if any(mp == r or mp.startswith(r + b"/") for r in rs)}
    return [os.fsdecode(mp) for mp in sorted(found, key=lambda p: (-p.count(b"/"), p))]


def read_mount_tables() -> tuple[bytes, bytes]:
    return pathlib.Path("/proc/self/mountinfo").read_bytes(), pathlib.Path("/proc/self/mounts").read_bytes()


@dataclasses.dataclass(frozen=True)
class ProcInfo:
    pid: int
    cmdline: str
    cgroup: str
    ppid: int = 0
    pgid: int = 0
    sid: int = 0
    starttime: int = 0  # clock ticks after boot (/proc/<pid>/stat field 22): PID + starttime = identity
    state: str = "S"


def parse_proc_stat(text: str) -> tuple[str, int, int, int, int]:
    """(state, ppid, pgrp, session, starttime) of a `/proc/<pid>/stat` line
    (`comm` may hold spaces and parentheses: split after the LAST ')')."""
    rest = text[text.rindex(")") + 2 :].split(" ")
    return rest[0], int(rest[1]), int(rest[2]), int(rest[3]), int(rest[19])


def read_proc(pid: int) -> ProcInfo | None:
    d = pathlib.Path("/proc") / str(pid)
    try:
        stat = (d / "stat").read_text(encoding="utf-8", errors="replace")
        cmd = (d / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace").strip()
        cg = (d / "cgroup").read_text(encoding="utf-8", errors="replace")
        state, ppid, pgid, sid, start = parse_proc_stat(stat)
    except (OSError, ValueError, IndexError):
        return None
    cgpath = ""
    for line in cg.split("\n"):
        if line.startswith("0::"):
            cgpath = line[3:]
    return ProcInfo(pid, cmd, cgpath, ppid, pgid, sid, start, state)


def read_procs() -> list[ProcInfo]:
    procs = []
    for d in pathlib.Path("/proc").iterdir():
        if d.name.isdigit():
            p = read_proc(int(d.name))
            if p is not None:
                procs.append(p)
    return procs


@dataclasses.dataclass(frozen=True)
class RunScope:
    """What makes a process verifiably THIS run's: inside the run's dedicated
    cgroup subtree, in the process group / session of a still-unreaped leader
    we spawned, or a descendant of the harness (which is a child subreaper, so
    orphans of the server re-parent to it). `markers` (paths in argv) are
    diagnostic only: an unrelated observer such as `tail -f <run>/server.log`
    matches them and must never be signalled."""

    harness_pid: int
    cgroup_parent: pathlib.Path | None = None
    sessions: frozenset[int] = frozenset()
    markers: tuple[str, ...] = ()


def _cgroup_rel(cgroup_parent: pathlib.Path | None) -> str | None:
    if cgroup_parent is None:
        return None
    with contextlib.suppress(ValueError):
        return "/" + str(cgroup_parent.relative_to(CGROUP_ROOT)).strip("/")
    return None


def _descends_from(p: ProcInfo, root: int, by_pid: dict[int, ProcInfo]) -> bool:
    cur, hops = p, 0
    while cur is not None and hops < 4096:
        if cur.ppid == root:
            return True
        if cur.ppid <= 1:
            return False
        cur, hops = by_pid.get(cur.ppid), hops + 1
    return False


def classify_processes(procs: Sequence[ProcInfo], scope: RunScope, exclude: Iterable[int] = ()) -> tuple[list[ProcInfo], list[ProcInfo]]:
    """(owned, diagnostic): `owned` are verified members of this run (leaks,
    and the only processes teardown may signal); `diagnostic` merely mention
    a run path in argv (reported, never signalled, never a failure)."""
    skip = set(exclude) | {scope.harness_pid}
    cg_rel = _cgroup_rel(scope.cgroup_parent)
    by_pid = {p.pid: p for p in procs}
    owned, diag = [], []
    for p in procs:
        if p.pid in skip or p.state in ("Z", "X"):
            continue
        in_cg = cg_rel is not None and (p.cgroup == cg_rel or p.cgroup.startswith(cg_rel + "/"))
        if in_cg or p.sid in scope.sessions or p.pgid in scope.sessions or _descends_from(p, scope.harness_pid, by_pid):
            owned.append(p)
        elif any(m and m in p.cmdline for m in scope.markers):
            diag.append(p)
    return owned, diag


def kill_verified(p: ProcInfo, sig: int = signal.SIGKILL) -> bool:
    """Signal `p` only if it is still the same process (PID + starttime),
    through a pidfd so PID reuse between the check and the signal is impossible."""
    try:
        fd = os.pidfd_open(p.pid)
    except (ProcessLookupError, PermissionError, OSError):
        return False
    try:
        cur = read_proc(p.pid)
        if cur is None or cur.starttime != p.starttime:
            return False
        signal.pidfd_send_signal(fd, sig)
    except (ProcessLookupError, PermissionError, OSError):
        return False
    finally:
        os.close(fd)
    return True


def reap_adopted(harness_pid: int | None = None) -> None:
    """Reap zombies the harness adopted as child subreaper (never a tracked Popen)."""
    me = os.getpid() if harness_pid is None else harness_pid
    with _CHILD_LOCK:
        tracked = set(_CHILDREN)
    for p in read_procs():
        if p.ppid == me and p.state == "Z" and p.pid not in tracked:
            with contextlib.suppress(ChildProcessError, OSError):
                os.waitpid(p.pid, os.WNOHANG)


PR_SET_CHILD_SUBREAPER = 36


def set_child_subreaper(on: bool) -> None:
    """Orphaned descendants re-parent to this process (not init), so a server
    child that double-forks / setsid()s is still provably this run's."""
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1 if on else 0, 0, 0, 0) != 0:
        raise GateError(f"prctl(PR_SET_CHILD_SUBREAPER) failed: errno {ctypes.get_errno()}")


def leak_step(scope: RunScope, diagnostics: list[str]) -> str | None:
    """Record verified-owned survivors (the failure), THEN kill only those
    (pidfd + starttime). Argv-marker matches go to `diagnostics` untouched."""
    owned, diag = classify_processes(read_procs(), scope)
    for p in diag:
        diagnostics.append(f"process {p.pid} mentions a run path but is not this run's (left alone): {p.cmdline[:120]!r} cgroup={p.cgroup}")
    problem = f"{len(owned)} process(es) of this run survived the server: {[(p.pid, p.cmdline[:80]) for p in owned[:5]]}" if owned else None
    for p in owned:
        kill_verified(p)
    deadline = time.monotonic() + 5
    while owned and time.monotonic() < deadline:
        cur = [read_proc(p.pid) for p in owned]
        if not any(c is not None and c.starttime == p.starttime and c.state not in ("Z", "X") for c, p in zip(cur, owned)):
            break
        time.sleep(0.05)
    reap_adopted(scope.harness_pid)
    return problem


def ip_route_json() -> tuple[int, str, str]:
    r = subprocess.run(["ip", "-4", "-j", "route", "show", "table", "all"], capture_output=True, text=True, check=False)
    return r.returncode, r.stdout, r.stderr


def routes_in_subnet(rc: int, out: str, subnet: str, err: str = "") -> list[str]:
    """Routes (all tables, any type: unicast, `local`, `broadcast`, ...) whose
    `dst`, `gateway` or `prefsrc` lies inside `subnet`, from
    `ip -4 -j route show table all`. Fails closed (GateError) on a nonzero exit,
    invalid JSON, or a route object it cannot interpret."""
    if rc != 0:
        raise GateError(f"`ip -4 -j route show table all` exited {rc}: {err.strip()[:300]!r}")
    try:
        routes = json.loads(out)
    except ValueError as exc:
        raise GateError(f"`ip -j route` output is not JSON: {exc}: {out[:200]!r}") from None
    if not isinstance(routes, list):
        raise GateError(f"`ip -j route` output is not a JSON list: {out[:200]!r}")
    net = ipaddress.ip_network(subnet)
    found = []
    for r in routes:
        if not isinstance(r, dict) or not isinstance(r.get("dst"), str):
            raise GateError(f"`ip -j route`: route without a dst: {r!r}"[:300])
        hit = False
        for key in ("dst", "gateway", "prefsrc"):
            v = r.get(key)
            if v is None or (key == "dst" and v == "default"):
                continue
            try:
                n = ipaddress.ip_network(str(v), strict=False)
            except ValueError:
                raise GateError(f"`ip -j route`: cannot parse {key}={v!r} in {r!r}"[:300]) from None
            if n.version == net.version and n.subnet_of(net):  # type: ignore[arg-type]
                hit = True
        if hit:
            found.append(" ".join(f"{k}={v}" for k, v in r.items() if k in ("type", "dst", "gateway", "dev", "table", "prefsrc")))
    return found


def cgroup_populated(path: pathlib.Path) -> bool:
    try:
        text = (path / "cgroup.events").read_text(encoding="utf-8")
    except OSError:
        return False
    return "populated 1" in text


def remove_cgroup_tree(path: pathlib.Path, kill_wait_s: float = 5.0) -> str | None:
    """Teardown of the run's cgroup parent. FIRST record what the server left
    behind (a populated tree, ANY child cgroup), THEN clean up (cgroup.kill,
    rmdir bottom-up). Anything left behind is a failure even when the
    corrective cleanup succeeds."""
    if not os.path.lexists(path):
        return None
    problems = []
    children = sorted((p for p in path.rglob("*") if p.is_dir() and not p.is_symlink()), key=lambda p: (-len(p.parts), str(p)))
    if cgroup_populated(path):
        problems.append(f"cgroup {path} still has processes after the server stopped")
    if children:
        problems.append(f"{len(children)} child cgroup(s) left under {path} after the server stopped: {[str(c.relative_to(path)) for c in children[:5]]}")
    if cgroup_populated(path):
        with contextlib.suppress(OSError):
            (path / "cgroup.kill").write_text("1", encoding="utf-8")
        deadline = time.monotonic() + kill_wait_s
        while cgroup_populated(path) and time.monotonic() < deadline:
            time.sleep(0.1)
    for d in [*children, path]:
        try:
            d.rmdir()
        except OSError as exc:
            problems.append(f"cannot remove cgroup {d}: {exc}")
    return "; ".join(problems) or None


# ---------------------------------------------------------------------------
# Real node (--node-local)
# ---------------------------------------------------------------------------


class ExecutableFile(bytes):
    """Image file content installed 0755 (e.g. a busybox httpd CGI script)."""


def build_image_layout(busybox: pathlib.Path, out_dir: pathlib.Path, files: dict[str, bytes]) -> str:
    """OCI image layout: static busybox + `IMAGE_APPLETS` + `files` (0644, or
    0755 for an `ExecutableFile`); returns the manifest digest."""
    blobs = out_dir / "blobs" / "sha256"
    blobs.mkdir(parents=True, exist_ok=True)
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as tf:
        dirs = {"bin", "etc", "tmp"} | {str(pathlib.PurePosixPath(f).parent) for f in files}
        for d in sorted(dirs):
            if d in ("", "."):
                continue
            ti = tarfile.TarInfo(d)
            ti.type, ti.mode = tarfile.DIRTYPE, 0o1777 if d == "tmp" else 0o755
            tf.addfile(ti)
        data = busybox.read_bytes()
        ti = tarfile.TarInfo("bin/busybox")
        ti.size, ti.mode = len(data), 0o755
        tf.addfile(ti, io.BytesIO(data))
        for applet in IMAGE_APPLETS:
            li = tarfile.TarInfo(f"bin/{applet}")
            li.type, li.linkname = tarfile.SYMTYPE, "busybox"
            tf.addfile(li)
        for name, content in sorted(files.items()):
            fi = tarfile.TarInfo(name)
            fi.size, fi.mode = len(content), 0o755 if isinstance(content, ExecutableFile) else 0o644
            tf.addfile(fi, io.BytesIO(content))
    layer_bytes = layer.getvalue()
    layer_sha = hashlib.sha256(layer_bytes).hexdigest()
    (blobs / layer_sha).write_bytes(layer_bytes)
    config = {
        "architecture": "amd64" if os.uname().machine == "x86_64" else "arm64",
        "os": "linux",
        "config": {"Env": ["PATH=/bin"], "Cmd": ["sh"], "WorkingDir": "/"},
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{layer_sha}"]},
    }
    cfg = json.dumps(config, separators=(",", ":")).encode()
    cfg_sha = hashlib.sha256(cfg).hexdigest()
    (blobs / cfg_sha).write_bytes(cfg)
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "size": len(cfg), "digest": f"sha256:{cfg_sha}"},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "size": len(layer_bytes), "digest": f"sha256:{layer_sha}"}],
    }
    man = json.dumps(manifest, separators=(",", ":")).encode()
    man_sha = hashlib.sha256(man).hexdigest()
    (blobs / man_sha).write_bytes(man)
    (out_dir / "manifest.json").write_bytes(man)
    return f"sha256:{man_sha}"


def trusted_dir_error(st: os.stat_result, path: pathlib.Path | str) -> str | None:
    """A directory we may create in / delete beneath: a real directory, owned by
    root or by us, and not group/other-writable unless sticky (`/tmp`), so no
    other user can rename or replace our entries in it."""
    if not stat.S_ISDIR(st.st_mode):
        return f"{path} is not a directory"
    if st.st_uid not in (0, os.geteuid()):
        return f"{path} is owned by uid {st.st_uid} (neither root nor us)"
    if st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX:
        return f"{path} is group/other-writable without the sticky bit"
    return None


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def open_trusted_dir(path: pathlib.Path | str) -> int:
    """fd of `path`, reached by an `O_NOFOLLOW | O_DIRECTORY` walk from `/` in
    which EVERY component (the trusted ancestors and `path` itself) passes
    `trusted_dir_error`. `path` must be absolute and canonical (no symlink, `.`
    or `..` components): a symlink anywhere fails with ELOOP/ENOTDIR."""
    p = pathlib.PurePosixPath(os.fspath(path))
    if not p.is_absolute() or any(c in (".", "..") for c in p.parts):
        raise GateError(f"{path}: not an absolute canonical path")
    fd = os.open("/", _DIR_FLAGS)
    try:
        cur = pathlib.PurePosixPath("/")
        for part in p.parts[1:]:
            err = trusted_dir_error(os.fstat(fd), cur)
            if err:
                raise GateError(f"untrusted ancestor: {err}")
            try:
                nfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                raise GateError(f"{cur / part}: not a plain directory ({exc.strerror})") from None
            os.close(fd)
            fd, cur = nfd, cur / part
        err = trusted_dir_error(os.fstat(fd), cur)
        if err:
            raise GateError(err)
        return fd
    except BaseException:
        os.close(fd)
        raise


def path_components(path: pathlib.Path | str) -> tuple[pathlib.PurePosixPath, list[str]]:
    """(absolute path, its components) of `path` exactly as supplied -- NEVER
    resolved or normalized (a lexical `a/link/..` would hide `link`): a
    relative path is taken against `os.getcwd()` (the kernel's canonical cwd);
    `.` / `..` components are refused."""
    raw = os.fsdecode(os.fspath(path))
    if not raw:
        raise GateError("empty path")
    full = raw if raw.startswith("/") else os.getcwd().rstrip("/") + "/" + raw
    parts = [c for c in full.split("/") if c]
    bad = [c for c in parts if c in (".", "..")]
    if bad:
        raise GateError(f"{raw}: `.` / `..` components are refused (pass a plain path)")
    return pathlib.PurePosixPath("/" + "/".join(parts)), parts


def open_or_create_trusted_dir(path: pathlib.Path | str, mode: int = 0o700) -> tuple[pathlib.Path, int]:
    """(canonical path, fd) of directory `path`, walked component by component
    from `/` through directory fds (`O_DIRECTORY | O_NOFOLLOW`), straight from
    the UN-resolved supplied path: every component, including each existing
    ancestor and `path` itself, must pass `trusted_dir_error` BEFORE anything is
    looked up or created inside it; a missing component is created with
    `mkdir(dir_fd=...)` (`mode`) inside its already-verified parent and then
    re-opened no-follow and verified. A symlink anywhere is refused (ELOOP /
    ENOTDIR) and never followed, so nothing is created or touched behind it."""
    full, parts = path_components(path)
    fd = os.open("/", _DIR_FLAGS)
    try:
        cur = pathlib.PurePosixPath("/")
        for part in parts:
            err = trusted_dir_error(os.fstat(fd), cur)
            if err:
                raise GateError(f"untrusted ancestor: {err}")
            nfd = -1
            for _ in range(8):
                try:
                    nfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
                    break
                except FileNotFoundError:
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(part, mode, dir_fd=fd)
                except OSError as exc:
                    raise GateError(f"{cur / part}: not a plain directory ({exc.strerror}); symlinks are never followed") from None
            if nfd < 0:
                raise GateError(f"{cur / part}: cannot be opened as a directory")
            os.close(fd)
            fd, cur = nfd, cur / part
        err = trusted_dir_error(os.fstat(fd), cur)
        if err:
            raise GateError(err)
        return pathlib.Path(full), fd
    except BaseException:
        os.close(fd)
        raise


def fd_mount_id(fd: int) -> int:
    """The mount ID of the open file `fd` (`mnt_id:` of `/proc/self/fdinfo/<fd>`,
    the same value `statx(STATX_MNT_ID)` returns). Raises GateError when it
    cannot be read: callers fail CLOSED (never descend / delete on a guess)."""
    try:
        with open(f"/proc/self/fdinfo/{fd}", "rb") as fh:
            for line in fh.read().splitlines():
                if line.startswith(b"mnt_id:"):
                    return int(line.split(b":", 1)[1].strip())
    except (OSError, ValueError) as exc:
        raise GateError(f"cannot read the mount id of fd {fd}: {exc}") from None
    raise GateError(f"cannot read the mount id of fd {fd}: no mnt_id in /proc/self/fdinfo/{fd}")


def listdir_fd(fd: int) -> list[str]:
    """Entries of the open directory `fd`, read through a FRESH open of `.`
    relative to it (the same directory, no path lookup): a long-lived directory
    fd may not see entries created after it was opened / last read (btrfs
    caches the directory's last index per open file), and `os.listdir(fd)`
    shares and does not rewind its offset."""
    lfd = os.open(".", _DIR_FLAGS, dir_fd=fd)
    try:
        a, b = os.fstat(lfd), os.fstat(fd)
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
            raise OSError(f"fd {fd}: `.` is not the directory itself")
        os.lseek(lfd, 0, os.SEEK_SET)
        return os.listdir(lfd)
    finally:
        os.close(lfd)


class PinnedDir:
    """A fresh 0700 directory pinned at creation by OPEN directory fds: `dir_fd`
    (the directory itself) and `parent_fd` (its parent), both `O_DIRECTORY |
    O_NOFOLLOW`, plus its identity `(st_dev, st_ino)` and mount ID. Unmounting
    beneath it or deleting it first re-verifies the trusted ancestors and that
    the path is still that very directory; deletion works ONLY through the
    pinned fds (children via `dir_fd`, never crossing a mount: each child
    directory's own fd must carry the pinned mount ID), and removal is reported
    only once `fstat(dir_fd).st_nlink == 0` on the still-open pinned fd -- a
    renamed-away or replaced directory is never certified as removed."""

    def __init__(self, path: pathlib.Path, dir_fd: int, parent_fd: int) -> None:
        self.path = path
        self.dir_fd, self.parent_fd = dir_fd, parent_fd
        st = os.fstat(dir_fd)
        self.dev, self.ino = st.st_dev, st.st_ino
        self.mnt_id = fd_mount_id(dir_fd)
        self.removed = False

    @classmethod
    def create(cls, parent: pathlib.Path | str, prefix: str) -> PinnedDir:
        """Under `parent`, which must be absolute and canonical (never
        resolved: a symlink component is refused by `open_trusted_dir`)."""
        pfd = open_trusted_dir(parent)
        try:
            return cls.create_at(pfd, pathlib.Path(os.fspath(parent)), prefix)
        finally:
            os.close(pfd)

    @classmethod
    def create_at(cls, pfd: int, parent: pathlib.Path, prefix: str) -> PinnedDir:
        """Under the already-verified directory fd `pfd` (whose path is `parent`);
        `pfd` stays the caller's (the pin keeps its own duplicate)."""
        for _ in range(64):
            name = f"{prefix}{secrets.token_hex(6)}"
            try:
                os.mkdir(name, 0o700, dir_fd=pfd)
            except FileExistsError:
                continue
            fd = os.open(name, _DIR_FLAGS, dir_fd=pfd)
            parent_fd = -1
            try:
                os.fchmod(fd, 0o700)
                parent_fd = os.dup(pfd)
                os.set_inheritable(parent_fd, False)
                return cls(parent / name, fd, parent_fd)
            except BaseException:
                os.close(fd)
                if parent_fd >= 0:
                    os.close(parent_fd)
                raise
        raise GateError(f"cannot create a unique {prefix}* directory under {parent}")

    def close(self) -> None:
        """Release the pinned fds (idempotent)."""
        for attr in ("dir_fd", "parent_fd"):
            fd = getattr(self, attr)
            if fd >= 0:
                setattr(self, attr, -1)
                with contextlib.suppress(OSError):
                    os.close(fd)

    def __del__(self) -> None:  # pragma: no cover - safety net; `close()` is explicit
        with contextlib.suppress(Exception):
            self.close()

    def links(self) -> int | None:
        """`st_nlink` of the pinned directory itself (0 once it was removed)."""
        if self.dir_fd < 0:
            return None
        return os.fstat(self.dir_fd).st_nlink

    def verify(self) -> str | None:
        """The trusted ancestors still verify, the pinned parent fd is still the
        directory at `path.parent`, and `path` is still the pinned directory."""
        if self.dir_fd < 0:
            return f"{self.path}: pin already released"
        try:
            pfd = open_trusted_dir(self.path.parent)
        except GateError as exc:
            return f"{self.path}: {exc}"
        try:
            pst, mine = os.fstat(pfd), os.fstat(self.parent_fd)
            if (pst.st_dev, pst.st_ino) != (mine.st_dev, mine.st_ino):
                return f"{self.path.parent} is no longer the pinned parent directory"
            st = os.stat(self.path.name, dir_fd=pfd, follow_symlinks=False)
        except FileNotFoundError:
            links = self.links()
            if links:
                return f"{self.path} no longer exists at its path, but the pinned directory still does (st_nlink={links}: renamed away)"
            return f"{self.path} no longer exists"
        finally:
            os.close(pfd)
        if not stat.S_ISDIR(st.st_mode):
            return f"{self.path} is no longer a directory (mode {stat.filemode(st.st_mode)})"
        if (st.st_dev, st.st_ino) != (self.dev, self.ino):
            return f"{self.path} was replaced: (st_dev, st_ino) {(st.st_dev, st.st_ino)} != pinned {(self.dev, self.ino)}"
        return None

    def _clear(self, fd: int, where: str, errors: list[str], depth: int = 0) -> None:
        """Delete every entry beneath the open directory `fd` THROUGH `fd`: a
        child directory is opened `O_DIRECTORY | O_NOFOLLOW`, checked to be the
        entry just listed and on the pinned mount (fail closed), and emptied
        through its own fd before `rmdir(name, dir_fd=fd)`."""
        if depth > 256:
            errors.append(f"{where}: nested too deeply")
            return
        try:
            names = listdir_fd(fd)
        except OSError as exc:
            errors.append(f"listdir({where}): {exc}")
            return
        for name in names:
            child = f"{where}/{name}"
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError as exc:
                errors.append(f"lstat({child}): {exc}")
                continue
            if not stat.S_ISDIR(st.st_mode):
                try:
                    os.unlink(name, dir_fd=fd)
                except OSError as exc:
                    errors.append(f"unlink({child}): {exc}")
                continue
            try:
                cfd = os.open(name, _DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                errors.append(f"open({child}): {exc}")
                continue
            try:
                cst = os.fstat(cfd)
                if (cst.st_dev, cst.st_ino) != (st.st_dev, st.st_ino):
                    errors.append(f"{child} changed while being removed; not descending")
                    continue
                try:
                    mnt = fd_mount_id(cfd)
                except GateError as exc:
                    errors.append(f"{child}: {exc}; not descending (fail closed)")
                    continue
                if mnt != self.mnt_id or cst.st_dev != self.dev:
                    errors.append(f"{child} is on another mount (mnt_id {mnt} != pinned {self.mnt_id}); not descending")
                    continue
                self._clear(cfd, child, errors, depth + 1)
                self._rmdir_pinned(fd, name, cfd, (cst.st_dev, cst.st_ino), child, errors)
            finally:
                os.close(cfd)  # only now: the removal was proven on this very fd

    @staticmethod
    def _rmdir_pinned(fd: int, name: str, cfd: int, ident: tuple[int, int], child: str, errors: list[str]) -> None:
        """`rmdir(name, dir_fd=fd)` of the emptied child whose fd `cfd` is
        STILL OPEN: only while the pinned child is linked and `name` is still
        it, and accepted only once `fstat(cfd).st_nlink == 0` -- an emptied
        child renamed away with an empty replacement put at `name` is never
        removed in its place, nor is the replacement's removal success."""
        try:
            links = os.fstat(cfd).st_nlink
            if links <= 0:
                errors.append(f"{child}: the pinned child directory is already unlinked (st_nlink={links}); not removing {name!r}")
                return
            cur = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            errors.append(f"{child} no longer exists at its name, but the pinned child is still linked (renamed away)")
            return
        except OSError as exc:
            errors.append(f"lstat({child}): {exc}")
            return
        if (cur.st_dev, cur.st_ino) != ident:
            errors.append(f"{child} was replaced: (st_dev, st_ino) {(cur.st_dev, cur.st_ino)} != pinned {ident}; not removing it")
            return
        try:
            os.rmdir(name, dir_fd=fd)
        except OSError as exc:
            errors.append(f"rmdir({child}): {exc}")
            return
        try:
            links = os.fstat(cfd).st_nlink
        except OSError as exc:
            errors.append(f"fstat({child}) after rmdir: {exc}")
            return
        if links != 0:
            errors.append(f"rmdir({child}) did not remove the pinned child directory (st_nlink={links}): something else was at its name")

    def remove(self) -> str | None:
        """Re-verify, delete through the pinned fds (every error is a failure,
        never ignored), and report success only once the pinned directory's
        own `st_nlink` is 0. A pinned directory that was renamed away (its old
        path missing, the directory still linked) is a failure, never success."""
        if self.removed:
            return None
        if self.dir_fd < 0:
            return f"{self.path}: pin already released (removal not verified)"
        if self.links() == 0:
            self.removed = True
            self.close()
            return None
        err = self.verify()
        if err:
            return f"refusing to delete: {err}"
        errors: list[str] = []
        self._clear(self.dir_fd, str(self.path), errors)
        if not errors:
            err = self.verify()  # the very directory still sits at its name in the pinned parent
            if err:
                errors.append(f"refusing to rmdir: {err}")
            else:
                try:
                    os.rmdir(self.path.name, dir_fd=self.parent_fd)
                except OSError as exc:
                    errors.append(f"rmdir({self.path}): {exc}")
        links = self.links()
        if links != 0:
            errors.append(f"{self.path} still exists after removal (pinned directory st_nlink={links})")
        else:
            self.removed = True
            self.close()
        return "; ".join(errors[:5]) or None


def unmount_beneath(pins: Sequence[PinnedDir]) -> str | None:
    """Record the mounts left beneath the run's pinned directories, then
    lazily unmount them -- only beneath a directory that still verifies as the
    pinned one (a replaced or symlinked path is reported, never unmounted under)."""
    problems = []
    mountinfo, mounts = read_mount_tables()
    for pin in pins:
        if pin.removed:
            continue
        if not os.path.lexists(pin.path):
            if pin.links():  # renamed away: its mounts can no longer be found by path
                problems.append(f"not unmounting beneath {pin.path}: {pin.verify()}")
            continue
        left = mounts_beneath([pin.path], mountinfo, mounts)
        err = pin.verify()
        if left:
            problems.append(f"{len(left)} mount(s) left beneath {pin.path}: {left[:5]}")
        if err:
            problems.append(f"not unmounting beneath {pin.path}: {err}")
            continue
        for mp in left:
            subprocess.run(["umount", "-l", os.fsencode(mp)], capture_output=True, check=False)
    return "; ".join(problems) or None


def private_dir(parent: pathlib.Path, prefix: str) -> pathlib.Path:
    """A fresh 0700 directory under a trusted `parent` (see `PinnedDir`)."""
    pin = PinnedDir.create(parent, prefix)
    pin.close()
    return pin.path


def sysctl_read(path: pathlib.Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def sysctl_write(path: pathlib.Path, value: str) -> None:
    path.write_text(value + "\n", encoding="utf-8")


def ipv4_conf_name(key: str) -> str | None:
    """`conf/<name>/<knob>` -> `<name>` (else None)."""
    parts = key.split("/")
    return parts[1] if len(parts) == 3 and parts[0] == "conf" else None


def ipv4_restore_order(key: str) -> tuple[int, str]:
    """`ip_forward`, then `conf/all/*`, `conf/default/*`, then interfaces."""
    name = ipv4_conf_name(key)
    rank = {None: 0, "all": 1, "default": 2}.get(name, 3)
    return rank, key


def ipv4_forward_snapshot() -> dict[str, str]:
    """`net.ipv4.ip_forward` plus every writable
    `net.ipv4.conf.<name>.<FORWARD_COUPLED_KNOBS>` (`all`, `default` and each
    existing interface), keyed by path relative to `IPV4_SYSCTL`."""
    snap: dict[str, str] = {}
    value = sysctl_read(IPV4_SYSCTL / "ip_forward")
    if value is None:
        raise GateError(f"cannot read {IPV4_SYSCTL / 'ip_forward'}")
    snap["ip_forward"] = value
    conf = IPV4_SYSCTL / "conf"
    names = sorted(p.name for p in conf.iterdir()) if conf.is_dir() else []
    for name in ("all", "default"):
        expect(name in names, f"missing {conf / name}")
    for name in names:
        for knob in FORWARD_COUPLED_KNOBS:
            path = conf / name / knob
            got = sysctl_read(path) if os.access(path, os.W_OK) else None
            if got is not None:
                snap[f"conf/{name}/{knob}"] = got
            elif name in ("all", "default"):
                raise GateError(f"cannot snapshot {path}")
    return snap


def restore_sysctls(snap: dict[str, str], keys: list[str], problems: list[str]) -> None:
    """Writes back each `snap[key]` that differs now. A vanished interface
    (`conf/<iface>` gone) is skipped; `ip_forward`, `all` and `default` are not."""
    for key in keys:
        path = IPV4_SYSCTL / key
        name = ipv4_conf_name(key)
        if name not in (None, "all", "default") and not path.parent.exists():
            continue
        want = snap[key]
        if sysctl_read(path) == want:
            continue
        try:
            sysctl_write(path, want)
        except OSError as e:
            if name not in (None, "all", "default") and not path.parent.exists():
                continue  # the interface vanished mid-restore
            problems.append(f"net.ipv4.{key.replace('/', '.')} restore to {want!r} failed: {e}")
            continue
        back = sysctl_read(path)
        if back != want:
            problems.append(f"net.ipv4.{key.replace('/', '.')} not restored to {want!r} (reads {back!r})")


def ethtool(args: Sequence[str]) -> tuple[int, str, str]:
    """Runs `ethtool <args>` -> (returncode, stdout, stderr); 127 when no
    `ethtool` is installed, 126 when it cannot be run."""
    exe = shutil.which("ethtool") or next((p for p in ("/usr/sbin/ethtool", "/sbin/ethtool") if os.access(p, os.X_OK)), None)
    if exe is None:
        return 127, "", "ethtool not found"
    try:
        p = subprocess.run([exe, *args], capture_output=True, text=True, check=False, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        return 126, "", str(e)
    return p.returncode, p.stdout, p.stderr


def lro_state(out: str) -> tuple[bool, bool] | None:
    """`ethtool -k` output -> `(on, fixed)` of `large-receive-offload`
    (current state: `off [requested on]` is off); None when not reported."""
    for line in out.splitlines():
        key, sep, rest = line.strip().partition(":")
        if sep and key == LRO_FEATURE:
            words = rest.split()
            if not words or words[0] not in ("on", "off"):
                return None
            return words[0] == "on", "[fixed]" in words[1:]
    return None


def lro_requested_on(out: str) -> bool:
    """`ethtool -k` output reports a changeable (not `[fixed]`) LRO that is
    `off [requested on]`: the operator's requested LRO bit, which Linux
    `dev_disable_lro` CLEARS when `ip_forward` flips `0 -> 1` (silently losing
    the setting; turning it back on later would not be a restore)."""
    for line in out.splitlines():
        key, sep, rest = line.strip().partition(":")
        if sep and key == LRO_FEATURE:
            words = rest.split()
            return bool(words) and words[0] == "off" and "[requested on]" in rest and "[fixed]" not in words[1:]
    return False


def net_interfaces() -> list[str]:
    """Every non-loopback network device of the node's netns."""
    try:
        names = sorted(p.name for p in SYS_CLASS_NET.iterdir())
    except OSError as e:
        raise GateError(f"cannot list {SYS_CLASS_NET}: {e}") from None
    return [n for n in names if n != "lo"]


def probe_lro(name: str) -> tuple[bool, bool] | None:
    rc, out, _err = ethtool(["-k", name])
    return lro_state(out) if rc == 0 else None


def lro_on_interfaces() -> list[str]:
    """The interfaces whose LRO is `on` and changeable (not `[fixed]`): those
    an `ip_forward` `0 -> 1` turns off (`dev_disable_lro`) and teardown must
    turn back on. Fails closed (`GateError`) when any interface's LRO state
    cannot be probed (e.g. no `ethtool`), or reads `off [requested on]`
    (`lro_requested_on`: the flip would clear that requested bit): the gate
    then never flips `ip_forward`, so it never leaves an LRO change it could
    not undo."""
    on = []
    for name in net_interfaces():
        rc, out, err = ethtool(["-k", name])
        state = lro_state(out) if rc == 0 else None
        if state is None:
            if not (SYS_CLASS_NET / name).exists():
                continue  # vanished meanwhile: nothing to restore
            raise GateError(
                f"cannot probe LRO of {name} (`ethtool -k {name}`: rc={rc} {err.strip()[:200]!r}): refusing to enable "
                "net.ipv4.ip_forward, which disables LRO the gate could not verify or restore "
                "(install ethtool, or enable net.ipv4.ip_forward before the gate)"
            )
        if lro_requested_on(out):
            raise GateError(
                f"LRO of {name} reads `off [requested on]` (`ethtool -k {name}`): refusing to enable net.ipv4.ip_forward, "
                "whose `dev_disable_lro` would silently clear that requested LRO setting "
                f"(enable net.ipv4.ip_forward before the gate, or clear the request with `ethtool -K {name} lro off`)"
            )
        if state == (True, False):
            on.append(name)
    return on


def restore_lro(names: Sequence[str], problems: list[str]) -> None:
    """Turns LRO back `on` on each of `names` (`lro_on_interfaces` before the
    gate's `ip_forward` `0 -> 1`) and reads it back. A vanished interface is
    skipped; one already `on` again is not written."""
    for name in names:
        if not (SYS_CLASS_NET / name).exists():
            continue
        state = probe_lro(name)
        if state is not None and state[0]:
            continue
        rc, _out, err = ethtool(["-K", name, "lro", "on"])
        if rc != 0:
            if not (SYS_CLASS_NET / name).exists():
                continue  # vanished mid-restore
            problems.append(f"LRO of {name} not restored to on (`ethtool -K {name} lro on`: rc={rc} {err.strip()[:200]!r})")
            continue
        state = probe_lro(name)
        if state is None or not state[0]:
            problems.append(f"LRO of {name} not restored to on (reads {state!r})")


class RealNode:
    """Everything --node-local acquires on the node, and its verified release."""

    def __init__(self, gate: str, args: argparse.Namespace, run_dir: pathlib.Path, image_files: dict[str, bytes], run_pin: PinnedDir | None = None) -> None:
        self.gate, self.args, self.run_dir, self.image_files = gate, args, run_dir, image_files
        self.run_pin = run_pin
        self.bin_dir = pathlib.Path(args.bin_dir).resolve()
        self.lock_fd: int | None = None
        self.rt_dir: pathlib.Path | None = None
        self.rt_pin: PinnedDir | None = None
        self.cg_parent: pathlib.Path | None = None
        self.registry: Any = None
        self.image = ""
        #: `ipv4_forward_snapshot` of the node before the gate wrote anything;
        #: None when the gate owns nothing (`ip_forward` was already on).
        self.ip_forward_initial: dict[str, str] | None = None
        self.ip_forward_set = False
        #: Interfaces whose LRO the gate's `ip_forward` `0 -> 1` turned off.
        self.lro_restore: list[str] = []

    def setup(self) -> RealNodeArgs:
        expect(os.geteuid() == 0, "--node-local requires root (mount, cgroup, CNI)")
        busybox = pathlib.Path(self.args.busybox or shutil.which("busybox") or "/usr/bin/busybox")
        expect(busybox.is_file(), f"missing static busybox at {busybox} (--busybox)")
        expect(shutil.which("ip") is not None, "missing iproute2 `ip`")
        NODE_LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(NODE_LOCK_PATH, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise GateError(f"another release kubectl gate holds {NODE_LOCK_PATH}") from None
        self.lock_fd = fd
        rc, out, err = ip_route_json()
        stray = routes_in_subnet(rc, out, CNI_SUBNET, err)
        expect(not stray, f"routes into {CNI_SUBNET} exist before this run (not ours; refusing): {stray[:3]}")
        node_ip = getattr(self.args, "node_ip", "") or detect_node_ipv4()
        self.enable_ip_forward()
        self.rt_pin = PinnedDir.create(RUN_PARENT, NODE_DIR_PREFIX)
        self.rt_dir = self.rt_pin.path
        cg = CGROUP_ROOT / f"{NODE_DIR_PREFIX}{secrets.token_hex(6)}"
        cg.mkdir(mode=0o755)
        self.cg_parent = cg
        cds = load_module("rk_coredns_stock_gate", COREDNS_GATE)
        cni_bin = cds.ensure_cni_plugins(self.run_dir, pathlib.Path(self.args.cni_bin_dir) if self.args.cni_bin_dir else None)
        cni_conf, _ = cds.write_cni_config(self.run_dir)
        layout = self.run_dir / "image"
        build_image_layout(busybox, layout, self.image_files)
        self.registry, port, _thread = cds.start_local_oci_registry(layout)
        self.image = f"127.0.0.1:{port}/library/busybox:test"
        return RealNodeArgs(
            rt_socket=self.rt_dir / "rt.sock",
            runtime_bin_dir=self.bin_dir,
            cgroup_parent=self.cg_parent,
            cni_conf_dir=pathlib.Path(cni_conf),
            cni_bin_dir=pathlib.Path(cni_bin),
            registry=f"127.0.0.1:{port}",
            node_ip=node_ip,
        )

    def enable_ip_forward(self) -> None:
        """The ptp CNI plugin turns `net.ipv4.ip_forward` on at every ADD (its
        `ipam.ConfigureIface` + `ip.EnableForward`): a node mutation of the
        gate's chosen CNI, not of the server (`--no-proxy`). The gate owns it
        explicitly -- enabled here, before the server starts, and restored
        (read back) by `ip_forward_step` at teardown. Every knob the kernel
        rewrites alongside it (`FORWARD_COUPLED_KNOBS`) is snapshotted first,
        and so is every interface whose LRO it turns off (`lro_on_interfaces`,
        failing closed before any write).

        Already on: the gate writes nothing and owns nothing -- teardown is a
        complete no-op for sysctls and NICs (an external change made during the
        run, e.g. host hardening, is never reverted)."""
        self.ip_forward_initial, self.ip_forward_set, self.lro_restore = None, False, []
        now = sysctl_read(IPV4_SYSCTL / "ip_forward")
        if now is None:
            raise GateError(f"cannot read {IPV4_SYSCTL / 'ip_forward'}")
        if now == "1":
            return
        snap = ipv4_forward_snapshot()
        lro = lro_on_interfaces()
        self.ip_forward_initial, self.lro_restore = snap, lro
        sysctl_write(IPV4_SYSCTL / "ip_forward", "1")
        self.ip_forward_set = True

    def markers(self) -> list[str]:
        return [str(p) for p in (self.rt_dir, self.cg_parent, self.run_dir) if p is not None]

    def scope(self) -> RunScope:
        return RunScope(os.getpid(), self.cg_parent, frozenset(), tuple(self.markers()))

    def cgroup_step(self) -> str | None:
        return remove_cgroup_tree(self.cg_parent) if self.cg_parent is not None else None

    def mounts_step(self) -> str | None:
        pins = [p for p in (self.run_pin, self.rt_pin) if p is not None]
        return unmount_beneath(pins)

    def routes_step(self) -> str | None:
        rc, out, err = ip_route_json()
        left = routes_in_subnet(rc, out, CNI_SUBNET, err)
        return f"pod routes left behind: {left[:5]}" if left else None

    def ip_forward_step(self) -> str | None:
        """Restores `net.ipv4.ip_forward` FIRST, then every snapshotted
        `net.ipv4.conf.<name>.{forwarding,accept_redirects}` the kernel rewrote
        alongside it (`all`, `default`, then each interface), and reads every
        one back. Interfaces gone by teardown (pod veths) are skipped; `all` and
        `default` never are. Also fails when `ip_forward` at teardown is
        neither the recorded value nor the `1` the gate set (a foreign change).
        Finally turns LRO back on (read back) on every interface the gate's
        `ip_forward` `0 -> 1` disabled it on (`restore_lro`) -- ONLY once the
        `ip_forward` restore wrote without error AND reads back `"0"`: with
        forwarding still on, any `ethtool -K` is skipped (`dev_disable_lro`
        would undo it) and teardown fails. Nothing recorded (`ip_forward` was
        already on): writes nothing."""
        if self.ip_forward_initial is None:
            return None
        snap = self.ip_forward_initial
        problems = []
        initial = snap.get("ip_forward")
        if initial is None:
            return "net.ipv4.ip_forward was not snapshotted"
        fwd = IPV4_SYSCTL / "ip_forward"
        now = sysctl_read(fwd)
        owned = {initial, "1"} if self.ip_forward_set else {initial}
        if now not in owned:
            problems.append(f"net.ipv4.ip_forward changed {initial!r} -> {now!r} during the run (not by the gate)")
        # `ip_forward` first, on its own: its write and read-back gate the LRO restore.
        fwd_problems: list[str] = []
        restore_sysctls(snap, ["ip_forward"], fwd_problems)
        problems.extend(fwd_problems)
        restore_sysctls(snap, sorted((k for k in snap if k != "ip_forward"), key=ipv4_restore_order), problems)
        # Final read-back of everything still present (a later write must not
        # have re-clobbered an earlier one).
        for key in sorted(snap, key=ipv4_restore_order):
            path = IPV4_SYSCTL / key
            if ipv4_conf_name(key) in (None, "all", "default") or path.exists():
                back = sysctl_read(path)
                if back != snap[key]:
                    problems.append(f"net.ipv4.{key.replace('/', '.')} reads {back!r} after restore (was {snap[key]!r})")
        fwd_back = sysctl_read(fwd)
        if fwd_problems or fwd_back != "0":
            problems.append(
                f"net.ipv4.ip_forward not verifiably back to '0' (reads {fwd_back!r}): "
                f"LRO restore skipped on {self.lro_restore or 'no interface'} (no `ethtool -K` while forwarding)"
            )
        else:
            restore_lro(self.lro_restore, problems)  # `ip_forward` verified back off
        return "; ".join(dict.fromkeys(problems)) or None

    def rt_dir_step(self) -> str | None:
        if self.rt_pin is None or self.rt_pin.removed:
            return None
        if os.path.lexists(self.rt_pin.path) and mounts_beneath([self.rt_pin.path], *read_mount_tables()):
            return f"{self.rt_pin.path} still has mounts (not removed)"
        return self.rt_pin.remove()  # a renamed-away directory is a failure (pinned fds)

    def registry_step(self) -> str | None:
        if self.registry is not None:
            self.registry.shutdown()
            self.registry.server_close()
        return None

    def unlock_step(self) -> str | None:
        if self.lock_fd is not None:
            fcntl.flock(self.lock_fd, fcntl.LOCK_UN)
            os.close(self.lock_fd)
            self.lock_fd = None
        return None

    def teardown_steps(self, diagnostics: list[str]) -> list[tuple[str, Callable[[], str | None]]]:
        return [
            ("leaked processes", lambda: leak_step(self.scope(), diagnostics)),
            ("cgroup", self.cgroup_step),
            ("mounts", self.mounts_step),
            ("pod routes", self.routes_step),
            ("net.ipv4.ip_forward", self.ip_forward_step),
            ("runtime socket directory", self.rt_dir_step),
            ("image registry", self.registry_step),
        ]


# ---------------------------------------------------------------------------
# Cluster helpers
# ---------------------------------------------------------------------------


def wait_until(desc: str, fn: Callable[[], Any], timeout: float, interval: float = 0.25, on_timeout: Callable[[], str] | None = None) -> Any:
    deadline = time.monotonic() + timeout
    while True:
        got = fn()
        if got:
            return got
        if time.monotonic() > deadline:
            extra = on_timeout() if on_timeout else ""
            raise GateError(f"timed out after {timeout:.0f}s waiting for {desc} {extra}")
        time.sleep(interval)


def container_status(pod: dict[str, Any], name: str) -> dict[str, Any]:
    for cs in (pod.get("status") or {}).get("containerStatuses") or []:
        if cs.get("name") == name:
            return cs
    return {}


def pod_running(pod: dict[str, Any], containers: Sequence[str], min_restarts: int = 0) -> bool:
    if (pod.get("status") or {}).get("phase") != "Running":
        return False
    for c in containers:
        cs = container_status(pod, c)
        if "running" not in (cs.get("state") or {}) or int(cs.get("restartCount", 0)) < min_restarts:
            return False
    return True


def get_pod(k: Kubectl, ns: str, name: str) -> dict[str, Any]:
    r = k.run("get", "pod", name, "-n", ns, "-o", "json", timeout=20)
    return json.loads(r.stdout) if r.rc == 0 else {}


def wait_pod_running(k: Kubectl, ns: str, name: str, containers: Sequence[str], timeout: float = 120.0, min_restarts: int = 0) -> dict[str, Any]:
    last: dict[str, Any] = {}

    def probe() -> dict[str, Any] | None:
        nonlocal last
        last = get_pod(k, ns, name)
        return last if pod_running(last, containers, min_restarts) else None

    return wait_until(
        f"pod {ns}/{name} running (restarts >= {min_restarts})", probe, timeout,
        on_timeout=lambda: json.dumps((last.get("status") or {}), sort_keys=True)[:1500],
    )  # fmt: skip


def ensure_namespace(k: Kubectl, ns: str) -> None:
    k.apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}})
    wait_until(f"serviceaccount {ns}/default", lambda: k.run("get", "serviceaccount", "default", "-n", ns, timeout=10).rc == 0, 60)


def pinned_kubectls(slots: Sequence[str], cache: pathlib.Path, kubeconfig: pathlib.Path, home_root: pathlib.Path) -> list[Kubectl]:
    versions = skew_install.load_versions()
    out = []
    for s in slots:
        home = home_root / f"kubectl-{s}"
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        out.append(Kubectl(skew_install.resolve(cache, "kubectl", s), s, versions["kubectl"][s]["version"], kubeconfig, home))
    return out


# ---------------------------------------------------------------------------
# Orchestration shared by the three gates
# ---------------------------------------------------------------------------


class Suite:
    """A gate's requirements. Subclasses implement `setup` (cluster objects,
    once) and `run_slot` (every requirement for one pinned kubectl)."""

    gate = ""
    namespace = ""

    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx

    def image_files(self) -> dict[str, bytes]:
        return {}

    @classmethod
    def required_rows(cls, slots: Sequence[str]) -> RequiredRows:
        """The complete row inventory a run over `slots` must produce (each row
        exactly once), with the statuses each row may end with."""
        raise GateError(f"{cls.__name__} declares no required-row inventory")

    def setup(self, k: Kubectl) -> None:
        raise NotImplementedError

    def run_slot(self, k: Kubectl, g: Gate) -> None:
        raise NotImplementedError

    def run_once(self, g: Gate) -> None:
        """Requirements independent of the kubectl slot (after every slot ran)."""

    def close(self) -> None:
        """Release harness-side resources (listeners, files); runs on every exit path."""


@dataclasses.dataclass
class Context:
    mode: str
    run_dir: pathlib.Path
    data_dir: pathlib.Path
    node_name: str
    image: str
    started_wall: float
    endpoint: Endpoint | None = None

    @property
    def real(self) -> bool:
        return self.mode == MODE_REAL

    @property
    def log_root(self) -> pathlib.Path:
        return self.data_dir / "logs"


def run_gate(gate_name: str, suite_cls: type[Suite], args: argparse.Namespace) -> int:
    """Boot the release server, run `suite_cls` for every pinned kubectl slot,
    tear down with verification and print the verdict. Exit 0 iff the verdict
    is PASS (node-local, full matrix), PARTIAL-PASS (node-local, partial
    `--kubectl`) or PREFLIGHT-PASS (fake-runtime); only PASS has
    `counts_for_gate: true` in the report."""
    global _GUARD
    reset_child_signal_state()  # before ANY child is spawned, whatever the entry point
    mode = resolve_mode(args)
    errs = validate_args(args)
    if errs:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        return 2
    bin_dir = pathlib.Path(args.bin_dir).resolve()
    missing = missing_bins(bin_dir, mode)
    if missing:
        print(f"ERROR: missing release binaries: {missing}", file=sys.stderr)
        return 2
    pinned = list(skew_install.load_versions()["kubectl"])
    slots = resolve_slots(args.kubectl, pinned)
    required = suite_cls.required_rows(slots)
    full_matrix = is_full_matrix(slots) and is_full_matrix(pinned)
    t0 = time.monotonic()
    # Walked, verified and created component by component through directory
    # fds from the supplied (never resolved) path: a symlink is refused, never followed.
    work, wfd = open_or_create_trusted_dir(args.work_dir)
    try:
        run_pin = PinnedDir.create_at(wfd, work, f"{gate_name}-")
    finally:
        os.close(wfd)
    run_dir = run_pin.path
    data_dir = run_dir / "data"
    g = Gate(gate_name, mode)
    teardown_failures: list[str] = []
    diagnostics: list[str] = []
    server: ReleaseServer | None = None
    node: RealNode | None = None
    kubectls: list[Kubectl] = []
    suite: Suite | None = None
    stop_info: dict[str, Any] = {"how": "not-started", "rc": None}
    interrupted: Interrupted | None = None
    run_dir_removed = False
    log(gate_name, f"mode={mode} server={bin_dir / SERVER_BIN} run_dir={run_dir} kubectl slots={slots} full-matrix={full_matrix}")
    with SignalGuard() as guard:
        _GUARD = guard
        subreaper = False
        try:
            set_child_subreaper(True)
            subreaper = True
            kubectls = pinned_kubectls(slots, pathlib.Path(args.cache_dir), data_dir / "admin.kubeconfig", run_dir / "home")
            image = FAKE_IMAGE
            real_args = None
            suite_probe = suite_cls(Context(mode, run_dir, data_dir, NODE_NAME, image, time.time()))
            if mode == MODE_REAL:
                node = RealNode(gate_name, args, run_dir, suite_probe.image_files(), run_pin)
                real_args = node.setup()
                image = node.image
            argv = server_argv(
                bin_dir, data_dir, api_port=pick_free_port(), metrics_port=pick_free_port(), mode=mode, real=real_args
            )
            log(gate_name, "starting " + " ".join(argv))
            server = ReleaseServer(argv, data_dir, run_dir / "server.log")
            server.start()
            server.wait_ready(kubectls[0])
            log(gate_name, f"{SERVER_BIN} /readyz = ok")
            ctx = Context(mode, run_dir, data_dir, NODE_NAME, image, time.time())
            ctx.endpoint = endpoint_from_kubeconfig(kubectls[0], run_dir / "secrets")
            suite = suite_cls(ctx)
            ready = suite
            if g.check("setup", lambda: (ready.setup(kubectls[0]), "cluster objects ready")[1]):
                for k in kubectls:
                    log(gate_name, f"kubectl {k.slot} ({k.version})")
                    suite.run_slot(k, g)
                suite.run_once(g)
        except Interrupted as exc:
            interrupted = exc
            g.fail("interrupted", str(exc))
        except GateError as exc:
            g.fail("bring-up", f"{exc}\n{server.tail() if server else ''}")
        finally:
            # Teardown AND report publication run with SIGINT/SIGTERM only
            # RECORDED (`held` never raises): a signal arriving here can neither
            # escape this `finally` nor skip the report or the exit code.
            with guard.held():
                for k in kubectls:
                    k.stop_all_bg()
                if suite is not None:
                    with contextlib.suppress(Exception):
                        suite.close()
                if server is not None:
                    stop_info = server.stop()
                steps: list[tuple[str, Callable[[], str | None]]] = [
                    ("server shutdown", lambda: "; ".join(server_stop_errors(stop_info)) or None),
                ]
                if node is not None:
                    steps += node.teardown_steps(diagnostics)
                else:
                    scope = RunScope(os.getpid(), None, frozenset(), (str(run_dir),))
                    steps.append(("leaked processes", lambda: leak_step(scope, diagnostics)))
                    steps.append(("mounts", lambda: unmount_beneath([run_pin])))
                teardown_failures = run_teardown(steps)
                kill_all_children()
                late = guard.take_pending()
                if late is not None and interrupted is None:
                    interrupted = Interrupted(late)
                    g.fail("interrupted", f"{interrupted} during teardown")
                # Removing the run directory is part of the verdict: it is done
                # and verified BEFORE the report is written and the node lock
                # is released (kept for inspection on --keep-workdir / FAIL).
                prelim = verdict(mode, g.results, teardown_failures, required=required, full_matrix=full_matrix)
                if not args.keep_workdir and prelim != VERDICT_FAIL:
                    teardown_failures += run_teardown([("run directory", run_pin.remove)])
                    # Proven on the pinned fd (st_nlink == 0), never by a path lookup.
                    run_dir_removed = bool(getattr(run_pin, "removed", False))
                if node is not None:
                    node.unlock_step()
                    rt_pin = getattr(node, "rt_pin", None)
                    if rt_pin is not None:
                        rt_pin.close()
                run_pin.close()
                if subreaper:
                    with contextlib.suppress(GateError, OSError):
                        set_child_subreaper(False)
                late = guard.take_pending()
                if late is not None and interrupted is None:
                    interrupted = Interrupted(late)
                    g.fail("interrupted", f"{interrupted} during teardown")
                # ONE commit point for the report AND the exit code (`finish_gate`):
                # a signal before it re-judges the run FAIL/interrupted (published
                # once); after it, `guard.absorb()` -- still inside `held()` --
                # absorbs every later signal, so `rc` always matches the report.
                rc = finish_gate(gate_name, args, g, mode, slots, required, full_matrix, kubectls, server, stop_info,
                                 teardown_failures, diagnostics, run_dir, run_dir_removed, interrupted, t0, guard)  # fmt: skip
            _GUARD = None
    return rc


def gate_report(
    gate_name: str, g: Gate, mode: str, required: RequiredRows, full_matrix: bool, kubectls: Sequence[Kubectl],
    server: ReleaseServer | None, stop_info: dict[str, Any], teardown_failures: list[str], diagnostics: list[str],
    run_dir_removed: bool, interrupted: Interrupted | None, secs: float,
) -> tuple[str, list[str], dict[str, Any]]:  # fmt: skip
    """(verdict, inventory errors, report document) of the run as it stands."""
    inventory = inventory_errors(g.results, required)
    final = verdict(mode, g.results, teardown_failures, required=required, full_matrix=full_matrix)
    report = {
        "gate": gate_name,
        "server": SERVER_BIN,
        "mode": mode,
        "verdict": final,
        "counts_for_gate": counts_for_gate(final),
        "full_matrix": full_matrix,
        "required_kubectl": list(REQUIRED_KUBECTL_SLOTS),
        "kubectl": {k.slot: k.version for k in kubectls},
        "server_argv": server.argv if server else None,
        "server_stop": stop_info,
        "results": [dataclasses.asdict(r) for r in g.results],
        "required_rows": sorted(required),
        "inventory_errors": inventory,
        "teardown_failures": teardown_failures,
        "teardown_diagnostics": diagnostics,
        "run_dir_removed": run_dir_removed,
        "interrupted_by_signal": interrupted.signum if interrupted is not None else None,
        "seconds": round(secs, 1),
    }
    return final, inventory, report


def _silence_stream(name: str) -> None:
    """After a failed write to `sys.<name>` (EPIPE: the reader is gone):
    point its fd at /dev/null, so neither a later write nor the interpreter's
    final flush can raise again (CPython would exit 120 then) and change the
    committed exit code. A stream without an fd is replaced by /dev/null."""
    stream = getattr(sys, name)
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        fd = -1
    if fd >= 0:
        with contextlib.suppress(OSError):
            devnull = os.open(os.devnull, os.O_WRONLY | os.O_CLOEXEC)
            try:
                os.dup2(devnull, fd)
            finally:
                os.close(devnull)
        return
    with contextlib.suppress(OSError):
        setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))  # noqa: SIM115 - lives until exit


def _emit(text: str, *, err: bool = False) -> None:
    """`print(..., flush=True)` that never raises: a diagnostic write cannot
    change the verdict or the committed exit code (`_silence_stream`)."""
    name = "stderr" if err else "stdout"
    try:
        print(text, file=getattr(sys, name), flush=True)
    except (OSError, ValueError):
        _silence_stream(name)


_TERM_SIGNALS = frozenset({signal.SIGINT, signal.SIGTERM})


@contextlib.contextmanager
def term_signals_blocked() -> Any:
    """SIGINT/SIGTERM BLOCKED in the calling thread for the duration: one
    arriving stays kernel-pending (`signal.sigpending()`) instead of running a
    handler between two steps of a commit. Blocking also runs any handler
    whose signal already arrived (CPython checks signals after the mask
    change), so the `SignalGuard` latch is current when the block starts. The
    previous mask is restored on exit, delivering what is pending to the
    installed handler (absorbed once the guard committed)."""
    old = signal.pthread_sigmask(signal.SIG_BLOCK, _TERM_SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


def pending_term_signal(guard: SignalGuard | None) -> int | None:
    """The first SIGINT/SIGTERM not yet acted on: recorded by `guard`'s
    handler (the Python latch, consumed), else kernel-pending while blocked."""
    late = guard.take_pending() if guard is not None else None
    if late is None:
        pend = signal.sigpending() & _TERM_SIGNALS
        late = int(min(pend)) if pend else None
    return late


def finish_gate(
    gate_name: str, args: argparse.Namespace, g: Gate, mode: str, slots: Sequence[str], required: RequiredRows,
    full_matrix: bool, kubectls: Sequence[Kubectl], server: ReleaseServer | None, stop_info: dict[str, Any],
    teardown_failures: list[str], diagnostics: list[str], run_dir: pathlib.Path, run_dir_removed: bool,
    interrupted: Interrupted | None, t0: float, guard: SignalGuard | None = None,
) -> int:  # fmt: skip
    """Decide the verdict and publish the report through ONE commit point,
    shared by the file and the exit code. Runs inside `guard.held()` (signals
    only recorded), and SIGINT/SIGTERM are BLOCKED (`term_signals_blocked`)
    across verdict finalization, the temp write + `fsync` (`stage_file`), the
    pending-signal check, the `os.replace`, the directory `fsync`
    (`StagedFile.commit`) and any recovery, until the outcome is absorbed:

      * a signal pending (Python latch OR `sigpending()`) at the check
        IMMEDIATELY before `os.replace`: the staged temp is discarded, the run
        is re-judged `FAIL` / `interrupted` and that report is published ONCE
        (no PASS was ever visible at --report), exit `128+signum`;
      * `os.replace` done but the directory `fsync` failed
        (`ReportNotDurable`): the publication did NOT commit. A signal that
        arrived meanwhile is recorded too; the committed file is replaced by
        the `FAIL` report -- or unlinked -- THROUGH THE PINNED directory fd,
        only while it is still the committed inode (`replace_committed`), and
        the exit code is 1 (or `128+signum`);
      * only once `os.replace` AND the directory `fsync` both succeeded does
        `guard.absorb()` (still blocked, so there is no gap) absorb every later
        signal: the exit code always matches the committed report.

    The summary and every later diagnostic print the PUBLISHED verdict (a
    failed publication prints FAIL, counts-for-gate=no) and never raise
    (`_emit`), so a closed stdout cannot override the committed exit code.
    Returns 0 iff the verdict is PASS / PARTIAL-PASS / PREFLIGHT-PASS and the
    report (if requested) was durably published; 1 or `128+signum` otherwise."""

    def take_late(where: str = "during report publication") -> bool:
        """Record the first pending signal; True iff it newly interrupted the run."""
        nonlocal interrupted
        late = pending_term_signal(guard)
        if late is not None and interrupted is None:
            interrupted = Interrupted(late)
            g.fail("interrupted", f"{interrupted} {where}")
            return True
        return False

    for f in teardown_failures:
        _emit(f"  [{FAIL}] teardown: {f}")
    for d in diagnostics:
        _emit(f"  [note] teardown: {d}")
    secs = time.monotonic() - t0

    def render() -> tuple[str, list[str], dict[str, Any]]:
        return gate_report(gate_name, g, mode, required, full_matrix, kubectls, server, stop_info,
                           teardown_failures, diagnostics, run_dir_removed, interrupted, secs)  # fmt: skip

    def encode(report: dict[str, Any]) -> bytes:
        return json.dumps(report, indent=2).encode("utf-8")

    #: The report (if requested) durably holds `final`.
    published = True
    with term_signals_blocked():
        take_late()
        while True:  # at most twice: `interrupted` goes from None to set only once
            final, inventory, report = render()
            if not args.report:
                if take_late():
                    continue
                break
            try:
                staged = stage_file(args.report, encode(report))
            except (OSError, GateError) as exc:
                published = False
                take_late()
                _emit(f"ERROR: cannot publish the report at {args.report}: {exc}", err=True)
                break
            try:
                # THE commit point: pending-signal check, os.replace, directory fsync.
                committed = staged.commit(abort_if=take_late)
            except ReportNotDurable as nd:
                try:
                    published = False
                    take_late("during the failed report publication")  # e.g. delivered during the failed fsync
                    _emit(f"ERROR: the report at {args.report} is not durable: {nd}", err=True)
                    g.fail("report publication", str(nd))
                    final, inventory, report = render()
                    # Never leave the (non-durable) PASS behind: overwrite / unlink it
                    # through the PINNED directory fd, never by re-resolving the path.
                    err = replace_committed(nd, encode(report))
                    if err:
                        _emit(f"ERROR: {args.report}: {err}", err=True)
                finally:
                    nd.close()
                break
            except (OSError, GateError) as exc:
                published = False
                take_late()
                _emit(f"ERROR: cannot publish the report at {args.report}: {exc}", err=True)
                break
            if not committed:
                continue  # a signal was pending before the rename: re-judged FAIL / interrupted
            break
        # The commit point passed (or publication failed for good): from here on
        # the file and the exit code are final; unblocking delivers into `absorb`.
        if guard is not None:
            guard.absorb()
    shown = final if published else VERDICT_FAIL
    rc = 0 if published and final in (VERDICT_PASS, VERDICT_PARTIAL, VERDICT_PREFLIGHT) else 1
    if interrupted is not None:
        rc = 128 + interrupted.signum
    for e in inventory:
        _emit(f"  [{FAIL}] inventory: {e}")
    if shown == VERDICT_FAIL and server is not None:
        _emit(f"---- {SERVER_BIN} log tail ----\n{server.tail()}")
    if not run_dir_removed:
        _emit(f"==> [{gate_name}] run directory kept: {run_dir}")
    if not published:
        _emit(f"==> [{gate_name}] the report was NOT published: verdict {final} is not reported (FAIL)")
    _emit(summary_line(gate_name, g.counts(), secs, [f"{k.slot}={k.version}" for k in kubectls], mode, shown))
    if shown == VERDICT_PREFLIGHT:
        _emit(f"==> [{gate_name}] fake-runtime pre-flight only: the gate itself needs --node-local (never reported as PASS)")
    if shown == VERDICT_PARTIAL:
        _emit(f"==> [{gate_name}] partial kubectl matrix {slots}: PARTIAL-PASS does not count for the gate (needs {', '.join(REQUIRED_KUBECTL_SLOTS)})")
    return rc


def self_test_ok(res: Any) -> bool:
    """A self-test passes only if tests ran, all succeeded, and NONE was
    skipped (a skipped scripted / mutation class -- e.g. no `openssl` -- means
    the gate's checks were not exercised) or expected to fail."""
    return bool(
        res.wasSuccessful() and res.testsRun > 0 and not res.skipped
        and not getattr(res, "expectedFailures", ()) and not getattr(res, "unexpectedSuccesses", ())
    )


def self_test(test_module: pathlib.Path) -> int:
    """`--self-test`: the gate's unit tests (pure checks + mock servers)."""
    import unittest

    mod = load_module(test_module.stem, test_module)
    suite = unittest.defaultTestLoader.loadTestsFromModule(mod)
    res = unittest.TextTestRunner(verbosity=1, stream=sys.stdout).run(suite)
    if res.skipped:
        print(f"ERROR: --self-test: {len(res.skipped)} test(s) skipped (mandatory): {[str(t) for t, _ in res.skipped][:5]}", flush=True)
    return 0 if self_test_ok(res) else 1


def _raise_interrupted(signum: int, _frame: Any) -> None:
    if _COMMITTED:  # the report and exit code are already committed: absorbed
        return
    raise Interrupted(signum)


def reset_child_signal_state() -> None:
    """SIGCHLD back to `SIG_DFL` and unblocked. Inherited `SIG_IGN` (`nohup`-
    style launchers, some CI runners) makes the kernel reap children itself:
    `waitid` then fails with ECHILD and a child's `exit 7` would be read as 0."""
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGCHLD})


def main_for(gate_name: str, suite_cls: type[Suite], description: str, default_work_dir: str, test_module: pathlib.Path, argv: list[str] | None) -> int:
    """Entry point. SIGINT/SIGTERM exit 130/143 from the very first
    instruction: the supervised build (`rk_release_build.py`) hands over with
    both BLOCKED, so a signal that arrived during the hand-over is still
    pending and is delivered here, under these handlers, on unblock.

    Once `run_gate` committed its report (`_COMMITTED`), a later SIGINT/SIGTERM
    is absorbed by these handlers and, on return, both are left IGNORED (the
    process is about to exit with the committed code) instead of restored, so
    no signal can turn a committed PASS into a 130/143 exit (or vice versa)."""
    global _COMMITTED
    _COMMITTED = False
    # `--bin-dir` skips the Cargo supervisor, which resets SIGCHLD: an inherited
    # SIGCHLD=SIG_IGN would make the kernel auto-reap every child, so `Kubectl.run`
    # could never read a real exit status. Reset it here, before anything spawns.
    reset_child_signal_state()
    old = {s: signal.signal(s, _raise_interrupted) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT, signal.SIGTERM})
        ap = argparse.ArgumentParser(description=description)
        add_common_args(ap, default_work_dir)
        args = ap.parse_args(argv)
        if args.self_test:
            return self_test(test_module)
        try:
            return run_gate(gate_name, suite_cls, args)
        except GateError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    except Interrupted as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 128 + exc.signum
    finally:
        for s, h in old.items():
            signal.signal(s, signal.SIG_IGN if _COMMITTED else h)


def now_rfc3339(offset_s: float = 0.0) -> str:
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%SZ")
