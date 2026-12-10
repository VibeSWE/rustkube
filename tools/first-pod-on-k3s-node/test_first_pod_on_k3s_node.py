#!/usr/bin/env python3
# RustKube build-graph gate `first-pod-on-k3s-node`.
#
# A `rustkube agent` joins an UPSTREAM-STYLE control plane the way a node joins
# K3s: an operator mints the node's client certificate (an approved
# `kubernetes.io/kube-apiserver-client-kubelet` CSR signed by the cluster's
# client CA -- K3s auto-approves no bootstrap CSR) and hands the agent a plain
# node kubeconfig (`rustkube agent --kubeconfig`). The node registers TAINTED
# and labelled, heartbeats its `coordination.k8s.io/v1` Lease, and runs a
# tolerating hostNetwork Pod created with stock kubectl to Ready; a
# non-tolerating Pod never lands on it; the agent survives a restart; the node
# is drained and deregistered cleanly.
#
# Targets:
#   --target local       (default) the SHIPPED `rustkube server --single-node
#                        --enable-agent-join` (zero bootstrap tokens, like K3s)
#                        plus `rustkube agent` as a second process: a hermetic,
#                        repeatable 2-process join on 127.0.0.1.
#   --target kubeconfig  an ISOLATED TEST cluster (e.g. a test-VM K3s) given by
#                        its admin kubeconfig. Refused unless
#                        `--test-cluster-ack <API-SERVER-HOST>` names the API
#                        server host exactly, and refused outright for any
#                        kubeconfig under rk-corpus/ or Backups/k3s/. Never point
#                        this at a homelab / production cluster.
#
# Target pinning: the selected context is read OFFLINE WITHOUT `--flatten`
# (`kubectl config view --raw --minify`), and EVERY file it references
# (certificate-authority, client-certificate, client-key, tokenFile) is
# resolved against the source file and refused if it lies under rk-corpus/ or
# Backups/k3s/ -- lexically, absolutely or symlink-resolved -- BEFORE any
# referenced byte is read. Dynamic credentials (user exec / auth-provider
# plugins, whose flags can name any file) and ambiguous path+inline pairs
# (client-go validation.go rejects them too) are refused outright; tokenFile
# wins over an inline token exactly as in client-go. Only then does the
# harness itself inline the validated files into a 0600 snapshot in the
# private 0700 workdir (kubectl never flattens: flattening would read an
# off-limits key and erase its path before the check), which is validated
# (acknowledged https host, cluster CA present, no insecure-skip-tls-verify)
# BEFORE the first network request. Every kubectl call -- through cleanup --
# uses only that snapshot (ambient KUBECONFIG / KUBERC / ~/.kube stripped), so
# a `kubectl config use-context` during the run cannot redirect anything.
#
# Ownership: the HARNESS creates the run's unique Node (`rk-firstpod-<run-id>`
# unless --node-name) itself, labelled `rustkube.io/first-pod-run=<run-id>` and
# tainted, with a plain `kubectl create` that fails closed on AlreadyExists
# (the run is refused, nothing is recorded), BEFORE the agent starts; the
# agent adopts it (rk-kubelet `register_node`: AlreadyExists -> adopt). Only
# the UID returned by THAT create response is recorded, and only that UID is
# ever cordoned (JSON patch with `test` ops on uid + run label) or deleted
# (`preconditions.uid` DELETE, run label re-checked). A Node someone else
# created -- even one a kubelet later labelled with our run id -- is never
# touched.
#
# Runtimes (`--runtime`): `fake` (default) is a SMOKE run that never counts for
# the milestone (`mode: fake-smoke`, `counts_for_gate: false`); `external`
# (`--runtime-socket`) uses a runtime the gate does not own and cannot crash, so
# it does not count either; `gate-owned` launches `rustkube-anchor` ->
# `rustkube-rt` from --bin-dir (root + cgroup v2) with a private, parser-checked
# CNI network config (`cni/net.d/10-rk-firstpod.conflist`: without one the
# kubelet's network is never ready, the Node stays Ready=False and the SIGKILL
# stage is unreachable), observes the real container process (cgroup
# `pod-<uid>/ctr-<id>`, PID, starttime) before and after a `SIGKILL` of
# `rustkube-rt`.
#
# Qualification: ONLY a passing `--runtime gate-owned` run against an isolated
# K3s (`--target kubeconfig` whose `/version` gitVersion carries `+k3s`) that
# observed the SIGKILL survival reports `counts_for_gate: true` /
# `milestone_verdict: pass`. `--target local --runtime gate-owned` is a
# `local-gate-owned-smoke` run: its survival result stays visible
# (`runtime_survival_verdict`) but it reports `counts_for_gate: false` /
# `milestone_verdict: not-qualifying-local-target`.
#
# `--self-test` runs only the offline checks (also run before every live run):
# SIGTERM process-group teardown of a real child harness, private 0700 tempdir
# confinement, non-vacuous Node Ready / Lease renewal / Pod Ready / status /
# containerID / taint-rejection / runtime-SIGKILL validators (every validator
# must reject mutated fixtures), the API-server guard, kubeconfig pinning (no
# network request before the snapshot is validated, relative CA paths,
# tls-server-name, off-limits credential paths refused before any flatten /
# read), Node ownership (harness-created UID only, AlreadyExists fails closed
# and cleans up nothing, UID-guarded cordon + delete), the gate-owned CNI
# config against rk-cni's parser rules, node-IP family selection, and report
# <-> exit-code <-> milestone-verdict <-> target agreement. It must
# pass under
# `python3`, `python3 -O` and `python3 -B -OO` (no `assert`, no docstrings).
#
# Exit codes: 0 gate passed, 1 gate failed, 2 usage / refused target,
# 128+N terminated by signal N (children torn down, workdir removed).

from __future__ import annotations

import argparse
import base64
import contextlib
import ctypes
import datetime
import errno
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

GATE = "first-pod-on-k3s-node"
WORKDIR_PREFIX = "rk-first-pod-k3s-"
NODE_PREFIX = "rk-firstpod-"
# Per-run ownership label carried by the Node this run registers.
RUN_LABEL_KEY = "rustkube.io/first-pod-run"
NODE_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,61}[a-z0-9])?$")
INTEROP_TAINT_KEY = "rustkube.io/interop"
INTEROP_TAINT_VALUE = "k3s"
INTEROP_TAINT_EFFECT = "NoSchedule"
INTEROP_LABELS = {"rustkube.io/interop": "k3s"}
KUBELET_SIGNER = "kubernetes.io/kube-apiserver-client-kubelet"
DEFAULT_IMAGE = "registry.k8s.io/pause:3.10"
STREAMING_IMAGE = "busybox:1.36"
POD_NAME = "rk-first-pod"
INTOLERANT_POD_NAME = "rk-first-pod-intolerant"
NOT_READY_TAINTS = ("node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable")
KUBELET_EVENT_REASONS = ("Pulling", "Pulled", "Created", "Started")
# `--runtime` -> report `mode`. Only a gate-owned real runtime can prove the
# milestone's "pod survives ... rt kill -9" exit criterion.
RUNTIME_MODES = {"fake": "fake-smoke", "external": "external-runtime", "gate-owned": "gate-owned-runtime"}
RUNTIME_BINS = ("rustkube-anchor", "rustkube-rt", "rustkube-launch")
RUNTIME_KILL_STAGE = "runtime-sigkill-survival"
# Only an isolated K3s reached through `--target kubeconfig` can qualify a run
# for the milestone; its `/version` gitVersion must carry the K3s suffix
# (`v1.31.4+k3s1`). A local RustKube server (`--target local`) never does.
QUALIFYING_TARGETS = ("kubeconfig",)
K3S_GIT_VERSION_RE = re.compile(r"^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?\+k3s\d*$")
LOCAL_GATE_OWNED_MODE = "local-gate-owned-smoke"
# The gate-owned agent's private CNI network config. rk-kubelet's
# `CniNetwork::ready()` is `rk_cni::discover_default_network(conf_dir).is_ok()`:
# without a parseable candidate the Node is Ready=False forever. The Pods are
# hostNetwork, so no plugin is ever executed (pod_worker skips CNI ADD).
CNI_CONF_NAME = "10-rk-firstpod.conflist"
CNI_NETWORK_NAME = "rk-firstpod"
CGROUP_ROOT = Path("/sys/fs/cgroup")
# Credential / corpus locations this gate must never read or target.
FORBIDDEN_PATH_PARTS = ("/rk-corpus/", "/Backups/k3s/")
MICRO_TIME_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")
CONTAINER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]*://\S+$")
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def log(msg: str) -> None:
    print(f"==> [{GATE}] {msg}", flush=True)


class CheckFailed(Exception):
    """A gate check failed (never an `assert`: the gate must work under -O)."""


class Interrupted(BaseException):
    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum


def expect(cond: object, msg: str) -> None:
    if not cond:
        raise CheckFailed(msg)


# --------------------------------------------------------------------------
# Process groups: every child runs in its own session; teardown signals the
# whole group (SIGTERM, then SIGKILL) and waits until no live member is left.
# --------------------------------------------------------------------------

_CHILDREN: dict[int, "ProcGroup"] = {}
_TEARING_DOWN = False


@contextlib.contextmanager
def blocked_signals():
    old = signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


def _unblock_in_child() -> None:
    # The signal mask survives fork+exec: without this every child would start
    # with SIGTERM blocked (we block it around Popen so a signal cannot land
    # between fork and child registration) and could only be SIGKILLed. The
    # harness is single-threaded, so preexec_fn is safe here.
    signal.pthread_sigmask(signal.SIG_UNBLOCK, SIGNALS)


def _on_signal(signum: int, _frame: object) -> None:
    if _TEARING_DOWN:
        return
    raise Interrupted(signum)


def install_signal_handlers() -> None:
    for s in SIGNALS:
        signal.signal(s, _on_signal)


def group_members(pgid: int) -> list[int]:
    """Live (non-zombie) processes of process group `pgid` (from /proc)."""
    out = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat", "rb") as f:
                raw = f.read()
        except OSError:
            continue
        rest = raw.rsplit(b")", 1)[-1].split()
        if len(rest) < 3:
            continue
        state, pgrp = rest[0], rest[2]
        if pgrp == str(pgid).encode() and state not in (b"Z", b"X"):
            out.append(int(d))
    return out


class ProcGroup:
    def __init__(self, label: str, argv: list[str], log_path: Path, env: dict[str, str] | None = None) -> None:
        self.label = label
        self.argv = argv
        self.log_path = log_path
        self.env = env
        self.proc: subprocess.Popen[bytes] | None = None
        self.pgid: int | None = None
        self.rc: int | None = None
        self.forced = False

    def start(self) -> "ProcGroup":
        expect(self.proc is None, f"{self.label} already running")
        self.rc, self.forced = None, False
        with blocked_signals():
            fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                self.proc = subprocess.Popen(
                    self.argv,
                    stdin=subprocess.DEVNULL,
                    stdout=fd,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    env=self.env,
                    preexec_fn=_unblock_in_child,
                )
            finally:
                os.close(fd)
            self.pgid = self.proc.pid
            _CHILDREN[self.pgid] = self
        return self

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def stop(self, timeout: float = 45.0) -> int | None:
        """SIGTERM the group, SIGKILL on timeout; returns the leader's exit code."""
        p, pgid = self.proc, self.pgid
        if p is None or pgid is None:
            return self.rc
        with blocked_signals():
            try:
                if p.poll() is None:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(pgid, signal.SIGTERM)
                    try:
                        p.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        self.forced = True
                        with contextlib.suppress(ProcessLookupError):
                            os.killpg(pgid, signal.SIGKILL)
                        with contextlib.suppress(subprocess.TimeoutExpired):
                            p.wait(timeout=10)
                deadline = time.monotonic() + 10
                while group_members(pgid) and time.monotonic() < deadline:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(pgid, signal.SIGTERM if time.monotonic() + 8 < deadline else signal.SIGKILL)
                    time.sleep(0.05)
                self.rc = p.returncode
            finally:
                _CHILDREN.pop(pgid, None)
                self.proc = None
        return self.rc

    def log_size(self) -> int:
        try:
            return os.lstat(self.log_path).st_size
        except OSError:
            return 0

    def output_since(self, offset: int) -> str:
        try:
            with open(self.log_path, "rb") as f:
                f.seek(offset)
                return f.read().decode("utf-8", errors="replace")
        except OSError:
            return ""

    def tail(self, n: int = 4000) -> str:
        return self.output_since(max(0, self.log_size() - n))


def teardown_all() -> None:
    global _TEARING_DOWN
    _TEARING_DOWN = True
    try:
        for g in list(_CHILDREN.values()):
            g.stop(timeout=20)
    finally:
        _TEARING_DOWN = False


# --------------------------------------------------------------------------
# Private, confined working directory.
# --------------------------------------------------------------------------


def confined(root: Path, name: str) -> Path:
    """`root/name` for a relative `name` without `..`, absolute parts or symlinks."""
    expect(bool(name) and not os.path.isabs(name), f"refusing non-relative workdir path {name!r}")
    parts = Path(name).parts
    expect(all(p not in ("..", ".", "") for p in parts), f"refusing escaping workdir path {name!r}")
    cur = root
    for part in parts:
        cur = cur / part
        if os.path.lexists(cur):
            expect(not os.path.islink(cur), f"refusing symlink inside the workdir: {cur}")
    real_root = os.path.realpath(root)
    expect(
        os.path.realpath(cur.parent) == real_root or os.path.realpath(cur.parent).startswith(real_root + os.sep),
        f"{name!r} escapes the workdir",
    )
    return cur


MOUNTINFO = Path("/proc/self/mountinfo")
_MNT_DETACH = 2  # <sys/mount.h>
_UMOUNT_NOFOLLOW = 8
_MOUNTINFO_ESCAPE = re.compile(rb"\\([0-7]{3})")


def mountinfo_mountpoints(raw: bytes) -> list[bytes]:
    """Every mount point (field 5, octal escapes decoded) of a raw
    `/proc/self/mountinfo`, in kernel order (later mounts stack on top).
    Malformed lines are skipped."""
    out = []
    for line in raw.split(b"\n"):
        fields = line.split(b" ")
        if len(fields) < 10 or b"-" not in fields[6:]:
            continue
        out.append(_MOUNTINFO_ESCAPE.sub(lambda m: bytes([int(m.group(1), 8) & 0xFF]), fields[4]))
    return out


def mounts_strictly_under(root: bytes, raw: bytes) -> list[bytes]:
    """Mount points STRICTLY inside `root` (never `root` itself, never a
    sibling sharing its prefix, never a path with `.`/`..` components),
    deepest first and, at equal depth, topmost (latest) first: the order to
    detach them in. A point stacked N times appears N times."""
    if not root.startswith(b"/") or root == b"/" or root.endswith(b"/"):
        return []
    prefix = root + b"/"
    hits = []
    for idx, mp in enumerate(mountinfo_mountpoints(raw)):
        if not mp.startswith(prefix):
            continue
        rel = mp[len(prefix) :].split(b"/")
        if any(c in (b"", b".", b"..") for c in rel):
            continue
        hits.append((len(rel), idx, mp))
    hits.sort(key=lambda h: (-h[0], -h[1]))
    return [h[2] for h in hits]


def no_symlink_below(root: bytes, path: bytes) -> bool:
    """`root` and every component of `path` below it exist and none is a
    symlink (lstat walk; `path` must lie strictly inside `root`)."""
    if not path.startswith(root + b"/"):
        return False
    cur = root
    for comp in [b""] + path[len(root) + 1 :].split(b"/"):
        cur = cur + b"/" + comp if comp else cur
        try:
            if stat.S_ISLNK(os.lstat(cur).st_mode):
                return False
        except OSError:
            return False
    return True


def _umount2_detach(path: bytes) -> int:
    """`umount2(path, MNT_DETACH | UMOUNT_NOFOLLOW)`: 0 or the errno."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fn = libc.umount2
    except (OSError, AttributeError):
        return errno.ENOSYS
    fn.argtypes = (ctypes.c_char_p, ctypes.c_int)
    fn.restype = ctypes.c_int
    if fn(path, _MNT_DETACH | _UMOUNT_NOFOLLOW) == 0:
        return 0
    return ctypes.get_errno() or errno.EIO


def read_mountinfo() -> bytes | None:
    try:
        return MOUNTINFO.read_bytes()
    except OSError:
        return None


def detach_mounts_under(root: Path, *, mountinfo=read_mountinfo, umount=_umount2_detach, passes: int = 4) -> tuple[bool, list[str]]:
    """Best-effort lazy-unmount every mount STRICTLY inside `root` (a kubelet
    projected tmpfs, an rt `sandboxes/*/{ipc,uts}` nsfs pin, ...) left behind
    by an aborted teardown, deepest first, never following a symlink and
    never touching anything outside `root`. Returns (no mounts remain under
    `root`, warnings); unprivileged callers just get EPERM warnings."""
    rb = os.fsencode(os.path.realpath(root))
    warnings: list[str] = []
    for _ in range(passes):
        raw = mountinfo()
        if raw is None:
            warnings.append(f"cannot read {MOUNTINFO}: mounts under {root} unknown")
            return False, warnings
        points = mounts_strictly_under(rb, raw)
        if not points:
            return True, warnings
        progress = False
        for mp in points:
            if not no_symlink_below(rb, mp):
                warnings.append(f"not unmounting {os.fsdecode(mp)}: missing or behind a symlink")
                continue
            rc = umount(mp)
            if rc == 0:
                progress = True
            elif rc not in (errno.EINVAL, errno.ENOENT):  # already gone with a detached parent
                warnings.append(f"umount {os.fsdecode(mp)}: {os.strerror(rc)}")
        if not progress:
            break
    raw = mountinfo()
    left = mounts_strictly_under(rb, raw) if raw is not None else None
    if left is None:
        warnings.append(f"cannot read {MOUNTINFO}: mounts under {root} unknown")
        return False, warnings
    if left:
        warnings.append(f"{len(left)} mount(s) still under {root}: {[os.fsdecode(m) for m in left][:8]}")
    return not left, warnings


class PrivateWorkdir:
    def __init__(self, base: str | None = None, keep: bool = False) -> None:
        self.base = Path(os.path.realpath(base or tempfile.gettempdir()))
        self.keep = keep
        self.path = Path()
        # Problems met while removing the workdir: recorded (and surfaced in
        # the JSON report) instead of raised, so cleanup never masks a verdict.
        self.cleanup_warnings: list[str] = []
        self._rmtree = shutil.rmtree
        self._detach = detach_mounts_under

    def __enter__(self) -> "PrivateWorkdir":
        bst = os.lstat(self.base)
        expect(stat.S_ISDIR(bst.st_mode), f"workdir base {self.base} is not a directory")
        self.path = Path(tempfile.mkdtemp(prefix=WORKDIR_PREFIX, dir=self.base))
        st = os.lstat(self.path)
        expect(stat.S_ISDIR(st.st_mode), "workdir is not a directory")
        expect(st.st_uid == os.geteuid(), "workdir is not owned by us")
        expect(stat.S_IMODE(st.st_mode) & 0o077 == 0, "workdir is group/other accessible")
        return self

    def file(self, name: str) -> Path:
        return confined(self.path, name)

    def write_private(self, name: str, data: bytes) -> Path:
        p = self.file(name)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return p

    def remove(self) -> list[str]:
        """Remove the workdir; returns warnings. Refuses (raises) on anything
        that is not our own workdir. Lingering mounts strictly inside it are
        detached first; if any survive (or mountinfo is unreadable) the tree
        is LEFT IN PLACE, because `rmtree` would descend into a bind mount and
        delete foreign data. An `rmtree` error is returned, not raised."""
        p = self.path
        if not p.name or not os.path.lexists(p):
            return []
        expect(not os.path.islink(p), f"refusing to remove symlinked workdir {p}")
        expect(Path(os.path.realpath(p.parent)) == self.base, f"refusing to remove {p}: not under {self.base}")
        expect(p.name.startswith(WORKDIR_PREFIX), f"refusing to remove {p}: not a gate workdir")
        clear, warnings = self._detach(p)
        if not clear:
            warnings.append(f"workdir {p} left in place: mounts may remain inside it")
            return warnings
        try:
            self._rmtree(p)
        except OSError as e:
            warnings.append(f"rmtree {p}: {e}")
        return warnings

    def __exit__(self, *exc: object) -> None:
        teardown_all()
        if self.keep:
            log(f"workdir kept at {self.path}")
            return
        try:
            self.cleanup_warnings.extend(self.remove())
        except Exception as e:  # noqa: BLE001 -- never mask the report or the body's exception
            self.cleanup_warnings.append(f"{type(e).__name__}: {e}")
        for w in self.cleanup_warnings:
            log(f"WARNING: workdir cleanup: {w}")


# --------------------------------------------------------------------------
# Target guard.
# --------------------------------------------------------------------------


def is_loopback_host(host: str) -> bool:
    host = host.strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def server_host(url: str) -> str:
    u = urllib.parse.urlsplit(url)
    expect(u.scheme == "https", f"API server {url!r} is not https://")
    expect(bool(u.hostname), f"API server {url!r} has no host")
    return (u.hostname or "").lower()


def check_target(url: str, ack: str | None, *, spawned_locally: bool) -> str:
    """Refuses any API server that is neither the one we spawned on loopback nor
    explicitly acknowledged (`--test-cluster-ack HOST`) as an isolated test cluster."""
    host = server_host(url)
    if spawned_locally:
        expect(is_loopback_host(host), f"spawned server is not on loopback: {host}")
        return host
    expect(
        ack is not None and ack.strip("[]").lower() == host,
        f"refusing API server host {host!r}: pass --test-cluster-ack {host} ONLY for an isolated "
        "test cluster (test VM K3s), never the homelab",
    )
    return host


def forbidden_path(path: str) -> str | None:
    """The off-limits location (rk-corpus/, Backups/k3s/) `path` lies under --
    as given, made absolute, or symlink-resolved -- else None."""
    forms = {path, os.path.abspath(os.path.expanduser(path)), os.path.realpath(os.path.expanduser(path))}
    for part in FORBIDDEN_PATH_PARTS:
        if any(part in f + "/" for f in forms):
            return part
    return None


def check_kubeconfig_path(path: str) -> Path:
    """The source kubeconfig as an absolute path (NOT symlink-resolved: stock
    kubectl resolves relative paths inside it against the directory it was
    named by), refusing rk-corpus/ and Backups/k3s/ in any form."""
    expect(bool(path), "no kubeconfig given")
    hit = forbidden_path(path)
    expect(hit is None, f"refusing kubeconfig {path!r}: {hit} is off limits for this gate")
    absolute = os.path.abspath(os.path.expanduser(path))
    expect(os.path.isfile(absolute), f"kubeconfig {path!r} is not a file")
    return Path(absolute)


def kubectl_env(home: Path) -> dict[str, str]:
    """kubectl environment with all ambient configuration stripped: no
    KUBECONFIG / KUBERC / KUBECTL_* / KUBE_*, HOME = the private workdir (no
    ~/.kube/config, no ~/.kube/kuberc), kuberc disabled."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("KUBE")}
    env["HOME"] = str(home)
    env["KUBECTL_KUBERC"] = "false"
    return env


def read_kubeconfig_view(kubectl: str, source: Path, home: Path) -> dict:
    """OFFLINE (no network request): the source kubeconfig's current context
    only (`--minify`), secrets kept (`--raw`), file references left as PATHS
    -- never `--flatten`, which would read (and erase the path of) a file
    before it is checked against the off-limits locations."""
    res = subprocess.run(
        [kubectl, f"--kubeconfig={source}", "config", "view", "--raw", "--minify", "-o", "json"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=kubectl_env(home),
        timeout=60,
    )
    expect(res.returncode == 0, f"kubectl config view --minify {source}: {res.stderr.strip()[-600:]}")
    try:
        view = json.loads(res.stdout)
    except ValueError as e:
        raise CheckFailed(f"kubectl config view {source}: not JSON: {e}") from None
    expect(isinstance(view, dict), f"kubectl config view {source}: not an object")
    return view


def resolve_kubeconfig_path(path: str, source: Path) -> str:
    """A kubeconfig file reference as stock kubectl resolves it: relative to
    the directory of the kubeconfig that names it (never the harness cwd)."""
    path = os.path.expanduser(path)
    if os.path.isabs(path):
        return os.path.normpath(path)
    return os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(source)), path))


# File-reference fields of a kubeconfig entry -> the inline field they become.
KUBECONFIG_FILE_FIELDS = {
    "clusters": (("certificate-authority", "certificate-authority-data"),),
    "users": (("client-certificate", "client-certificate-data"), ("client-key", "client-key-data"), ("tokenFile", "token")),
}


def _kubeconfig_entries(view: dict, section: str) -> list[tuple[str, dict]]:
    inner = "cluster" if section == "clusters" else "user"
    out = []
    for e in view.get(section) or []:
        e = e if isinstance(e, dict) else {}
        body = e.get(inner)
        out.append((str(e.get("name") or "?"), body if isinstance(body, dict) else {}))
    return out


# User credential mechanisms that run or configure arbitrary code whose file
# references (e.g. `--key=/path/symlink-into-Backups-k3s`) cannot be
# statically validated: refused outright, static credentials only.
DYNAMIC_CREDENTIAL_FIELDS = ("exec", "auth-provider")


def check_static_credentials(view: dict) -> None:
    """Pure (NO file is opened): refuses any user carrying a dynamic
    credential plugin (exec / auth-provider), and any entry setting BOTH a
    file reference and its inline form (CA, client cert, client key), as
    client-go's clientcmd validation.go does -- snapshotting must never
    silently pick one and change the identity or CA kubectl would use."""
    for name, body in _kubeconfig_entries(view, "users"):
        for key in DYNAMIC_CREDENTIAL_FIELDS:
            expect(
                body.get(key) is None,
                f"refusing user {name} {key} credential plugin: dynamic credentials cannot be checked against the "
                "off-limits locations (static client cert/key or token/tokenFile only; checked before any read)",
            )
    for section, fields in KUBECONFIG_FILE_FIELDS.items():
        for name, body in _kubeconfig_entries(view, section):
            for key, inline in fields:
                if key == "tokenFile":
                    continue  # both allowed: tokenFile wins (client-go round_trippers.go)
                expect(
                    not (body.get(key) and body.get(inline)),
                    f"refusing {section[:-1]} {name}: both {key} and {inline} are set (ambiguous; checked before any read)",
                )


def check_kubeconfig_refs(view: dict, source: Path) -> list[str]:
    """Static credentials only (check_static_credentials), then every file
    the (UNflattened) view references, resolved the way kubectl resolves it,
    refused if it lies under an off-limits location in ANY form (as given,
    absolute, symlink-resolved). Pure checks: NO referenced file is opened.
    Returns the resolved paths that passed."""
    check_static_credentials(view)
    checked = []

    def check(where: str, value: object, *, as_path: bool) -> None:
        if not isinstance(value, str) or not value:
            return
        forms = [value]
        if as_path:
            forms.append(resolve_kubeconfig_path(value, source))
        for f in forms:
            hit = forbidden_path(f)
            expect(hit is None, f"refusing {where} {value!r}: {hit} is off limits for this gate (checked before any read)")
        checked.append(forms[-1])

    for section, fields in KUBECONFIG_FILE_FIELDS.items():
        for name, body in _kubeconfig_entries(view, section):
            for key, _inline in fields:
                check(f"{section[:-1]} {name} {key}", body.get(key), as_path=True)
    return checked


def _read_validated(path: str) -> bytes:
    """Reads a kubeconfig-referenced file AFTER check_kubeconfig_refs passed,
    re-checking every form (TOCTOU belt) and reading the resolved file."""
    real = os.path.realpath(path)
    for f in (path, real):
        hit = forbidden_path(f)
        expect(hit is None, f"refusing {path!r}: {hit} is off limits for this gate")
    try:
        return Path(real).read_bytes()
    except OSError as e:
        raise CheckFailed(f"kubeconfig file {path!r}: {e}") from None


def inline_kubeconfig_files(view: dict, source: Path) -> dict:
    """The harness's own `--flatten`: a deep copy of the validated view with
    every file reference replaced by its inline form (`*-data`, `token`).
    Refuses (via check_kubeconfig_refs) BEFORE reading anything; path+inline
    conflicts are refused there, and a tokenFile REPLACES any inline token
    (client-go round_trippers.go: the token file wins), failing closed when
    it is unreadable or empty."""
    check_kubeconfig_refs(view, source)
    flat = json.loads(json.dumps(view))
    for section, fields in KUBECONFIG_FILE_FIELDS.items():
        for _name, body in _kubeconfig_entries(flat, section):
            for key, inline in fields:
                ref = body.pop(key, None)
                if not ref:
                    continue
                data = _read_validated(resolve_kubeconfig_path(str(ref), source))
                if key != "tokenFile":
                    body[inline] = b64(data)
                    continue
                try:
                    token = data.decode("utf-8").strip()
                except ValueError:
                    raise CheckFailed(f"tokenFile {ref!r} is not UTF-8") from None
                expect(bool(token), f"tokenFile {ref!r} is empty")
                body[inline] = token
    return flat


def kubeconfig_ca(cluster: dict, source: Path) -> bytes:
    data = cluster.get("certificate-authority-data")
    if data:
        try:
            pem = base64.b64decode(str(data), validate=True)
        except ValueError as e:
            raise CheckFailed(f"certificate-authority-data is not base64: {e}") from None
    else:
        ref = cluster.get("certificate-authority")
        expect(
            bool(ref),
            "kubeconfig cluster has no CA (certificate-authority[-data]): system-root or insecure trust is refused",
        )
        path = resolve_kubeconfig_path(str(ref), source)
        expect(forbidden_path(path) is None, f"refusing certificate-authority {path!r}: off limits for this gate")
        try:
            pem = Path(path).read_bytes()
        except OSError as e:
            raise CheckFailed(f"certificate-authority {path!r}: {e}") from None
    expect(b"-----BEGIN CERTIFICATE-----" in pem, "kubeconfig cluster CA is not a PEM certificate")
    return pem


def validate_kubeconfig_snapshot(view: dict, source: Path, ack: str | None, *, spawned_locally: bool) -> dict:
    """Pure, offline checks of the pinned single-context snapshot, run BEFORE
    the first network request (no admin credential is ever sent to an
    unacknowledged or unauthenticated TLS peer)."""
    check_static_credentials(view)
    contexts, clusters, users = (view.get(k) or [] for k in ("contexts", "clusters", "users"))
    expect(len(contexts) == 1 and len(clusters) == 1 and len(users) <= 1, "snapshot is not exactly one context")
    current = view.get("current-context") or ""
    ctx = contexts[0] or {}
    expect(bool(current) and ctx.get("name") == current, f"snapshot current-context {current!r} != {ctx.get('name')!r}")
    expect((ctx.get("context") or {}).get("cluster") == (clusters[0] or {}).get("name"), "snapshot context names another cluster")
    cluster = (clusters[0] or {}).get("cluster") or {}
    insecure = cluster.get("insecure-skip-tls-verify")
    expect(insecure in (None, False, "false"), "insecure-skip-tls-verify is refused: the API server's TLS identity must be verified")
    url = str(cluster.get("server") or "")
    host = check_target(url, ack, spawned_locally=spawned_locally)
    user = ((users[0] or {}).get("user") or {}) if users else {}
    for where, obj in (("cluster", cluster), ("user", user)):
        for key in ("certificate-authority", "client-certificate", "client-key", "tokenFile"):
            ref = obj.get(key)
            if ref:
                expect(
                    forbidden_path(resolve_kubeconfig_path(str(ref), source)) is None,
                    f"refusing {where} {key} {ref!r}: off limits for this gate",
                )
    tls_name = cluster.get("tls-server-name")
    expect(tls_name is None or isinstance(tls_name, str), "tls-server-name is not a string")
    return {
        "url": url,
        "host": host,
        "ca_pem": kubeconfig_ca(cluster, source),
        "tls_server_name": tls_name or None,
        "context": current,
    }


def pin_target(kubectl: str, source: Path, wd: "PrivateWorkdir", ack: str | None, *, spawned_locally: bool) -> tuple[Path, dict]:
    """Read the UNflattened view, refuse any off-limits file reference
    (before any referenced byte is read), inline the validated files, validate
    the snapshot (offline), then write it 0600 into the private workdir: the
    ONLY kubeconfig any later kubectl call uses."""
    view = read_kubeconfig_view(kubectl, source, wd.path)
    check_kubeconfig_refs(view, source)
    flat = inline_kubeconfig_files(view, source)
    target = validate_kubeconfig_snapshot(flat, source, ack, spawned_locally=spawned_locally)
    path = wd.write_private("target.kubeconfig", (json.dumps(flat, indent=2) + "\n").encode())
    return path, target


# --------------------------------------------------------------------------
# Pure validators (all raise CheckFailed; empty input never passes).
# --------------------------------------------------------------------------


def _meta(o: dict) -> dict:
    return o.get("metadata") or {}


def _status(o: dict) -> dict:
    return o.get("status") or {}


def _cond(conds: list, ty: str) -> dict:
    hits = [c for c in conds or [] if c.get("type") == ty]
    expect(len(hits) == 1, f"want exactly one {ty} condition, got {len(hits)}")
    return hits[0]


def check_node_registered(node: dict, name: str, labels: dict[str, str], taint: tuple[str, str, str]) -> str:
    md = _meta(node)
    expect(md.get("name") == name, f"node name {md.get('name')!r} != {name!r}")
    expect(bool(md.get("uid")), "node has no uid")
    got = md.get("labels") or {}
    expect(got.get("kubernetes.io/hostname") == name, "kubernetes.io/hostname label missing")
    expect(got.get("kubernetes.io/os") == "linux", "kubernetes.io/os label missing")
    for k, v in labels.items():
        expect(got.get(k) == v, f"node label {k}={v} missing (have {got.get(k)!r})")
    key, value, effect = taint
    taints = (node.get("spec") or {}).get("taints") or []
    expect(
        any(t.get("key") == key and t.get("value", "") == value and t.get("effect") == effect for t in taints),
        f"registration taint {key}={value}:{effect} missing: {taints}",
    )
    info = _status(node).get("nodeInfo") or {}
    expect(bool(info.get("kubeletVersion")), "status.nodeInfo.kubeletVersion empty")
    expect(str(info.get("containerRuntimeVersion", "")).startswith("rustkube"), "containerRuntimeVersion is not rustkube")
    port = ((_status(node).get("daemonEndpoints") or {}).get("kubeletEndpoint") or {}).get("Port")
    expect(isinstance(port, int) and port > 0, f"daemonEndpoints.kubeletEndpoint.Port {port!r}")
    cap = _status(node).get("capacity") or {}
    for r in ("cpu", "memory", "pods"):
        expect(r in cap, f"status.capacity.{r} missing")
    return f"uid={md['uid']} taints={len(taints)}"


def check_node_ready(node: dict, node_ip: str) -> str:
    st = _status(node)
    ready = _cond(st.get("conditions"), "Ready")
    expect(ready.get("status") == "True", f"Ready={ready.get('status')} ({ready.get('reason')}: {ready.get('message')})")
    for ty in ("MemoryPressure", "DiskPressure", "PIDPressure"):
        expect(_cond(st.get("conditions"), ty).get("status") == "False", f"{ty} is not False")
    taints = (node.get("spec") or {}).get("taints") or []
    bad = [t.get("key") for t in taints if t.get("key") in NOT_READY_TAINTS]
    expect(not bad, f"node still tainted {bad}")
    addrs = st.get("addresses") or []
    expect(
        any(a.get("type") == "InternalIP" and same_ip(a.get("address"), node_ip) for a in addrs),
        f"InternalIP {node_ip} missing: {addrs}",
    )
    return f"Ready since {ready.get('lastTransitionTime')}"


def parse_micro_time(ts: object) -> float:
    expect(isinstance(ts, str) and MICRO_TIME_RE.match(ts) is not None, f"not a metav1.MicroTime: {ts!r}")
    dt = datetime.datetime.strptime(str(ts), "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=datetime.timezone.utc)
    return dt.timestamp()


def check_lease(lease: dict, node: str, node_uid: str) -> float:
    md = _meta(lease)
    expect(md.get("namespace") == "kube-node-lease" and md.get("name") == node, f"lease {md.get('namespace')}/{md.get('name')}")
    spec = lease.get("spec") or {}
    expect(spec.get("holderIdentity") == node, f"holderIdentity {spec.get('holderIdentity')!r}")
    dur = spec.get("leaseDurationSeconds")
    expect(isinstance(dur, int) and dur > 0, f"leaseDurationSeconds {dur!r}")
    owners = md.get("ownerReferences") or []
    expect(
        any(o.get("kind") == "Node" and o.get("name") == node and o.get("uid") == node_uid for o in owners),
        f"lease not owned by Node {node} ({node_uid}): {owners}",
    )
    return parse_micro_time(spec.get("renewTime"))


def check_lease_renewed(first: dict, later: dict, node: str, node_uid: str) -> str:
    t0 = check_lease(first, node, node_uid)
    t1 = check_lease(later, node, node_uid)
    expect(t1 > t0, f"renewTime did not advance ({t0} -> {t1})")
    return f"renewed after {t1 - t0:.1f}s"


def check_pod_ready(pod: dict, node: str, node_ip: str, uid: str | None = None) -> str:
    md, spec, st = _meta(pod), pod.get("spec") or {}, _status(pod)
    if uid is not None:
        expect(md.get("uid") == uid, f"pod uid changed {uid} -> {md.get('uid')}")
    expect(spec.get("nodeName") == node, f"spec.nodeName {spec.get('nodeName')!r} != {node!r}")
    expect(st.get("phase") == "Running", f"phase {st.get('phase')!r}")
    for ty in ("Ready", "ContainersReady", "Initialized"):
        expect(_cond(st.get("conditions"), ty).get("status") == "True", f"{ty} is not True")
    expect(same_ip(st.get("hostIP"), node_ip), f"hostIP {st.get('hostIP')!r} != {node_ip}")
    host_ips = [h.get("ip") for h in st.get("hostIPs") or []]
    expect(bool(host_ips) and same_ip(host_ips[0], node_ip), f"hostIPs {host_ips}")
    if spec.get("hostNetwork"):
        expect(same_ip(st.get("podIP"), node_ip), f"hostNetwork podIP {st.get('podIP')!r} != {node_ip}")
    pod_ips = [p.get("ip") for p in st.get("podIPs") or []]
    expect(bool(st.get("podIP")) and pod_ips[:1] == [st.get("podIP")], f"podIP/podIPs mismatch {st.get('podIP')} {pod_ips}")
    expect(bool(st.get("startTime")), "status.startTime missing")
    expect(bool(st.get("qosClass")), "status.qosClass missing")
    want = [c.get("name") for c in spec.get("containers") or []]
    cs = st.get("containerStatuses") or []
    expect(want and sorted(c.get("name") for c in cs) == sorted(want), f"containerStatuses {[c.get('name') for c in cs]} != {want}")
    for c in cs:
        expect(c.get("ready") is True and c.get("started") is True, f"container {c.get('name')} not ready/started")
        expect("running" in (c.get("state") or {}), f"container {c.get('name')} not running: {c.get('state')}")
        cid = c.get("containerID", "")
        expect(CONTAINER_ID_RE.match(str(cid)) is not None, f"container {c.get('name')} containerID {cid!r}")
    return f"uid={md.get('uid')} ids={[c.get('containerID') for c in cs]}"


def check_kubelet_events(events: dict, pod: str) -> str:
    items = [
        e
        for e in events.get("items") or []
        if (e.get("involvedObject") or {}).get("name") == pod
        and "kubelet" in ((e.get("source") or {}).get("component"), e.get("reportingComponent"))
        and e.get("reason") in KUBELET_EVENT_REASONS
    ]
    expect(items, f"no kubelet {KUBELET_EVENT_REASONS} event for pod {pod}")
    return ",".join(sorted({e["reason"] for e in items}))


_ONE_TAINTED_NODE_RE = re.compile(r"(?<![0-9])1 node\(s\) had untolerated taint")


def names_untolerated_taint(message: object, key: str) -> bool:
    """A scheduler message attributing the rejection to the untolerated taint
    `key`. Upstream names every taint (`1 node(s) had untolerated taint
    {KEY: VALUE}`): the key must be among them. The RustKube scheduler
    aggregates (`N node(s) had untolerated taint(s)`): exactly ONE node may
    have been rejected for a taint -- with the Pod pinned by nodeSelector to
    our tainted node (and an otherwise identical tolerating Pod Running
    there), that node is ours."""
    m = message if isinstance(message, str) else ""
    if "untolerated taint" not in m:
        return False
    if "untolerated taint {" in m:
        return "{" + key + ":" in m
    return _ONE_TAINTED_NODE_RE.search(m) is not None


def check_taint_rejection(pod: dict, events: dict, key: str) -> str:
    """Concrete scheduler evidence that `pod` was evaluated and rejected for
    the untolerated taint `key`: `PodScheduled=False` / `Unschedulable` with a
    message naming the taint, or a `FailedScheduling` Event for THIS Pod UID
    naming it. A Pending Pod with an empty status (a busy or stopped
    scheduler) never passes."""
    md, spec, st = _meta(pod), pod.get("spec") or {}, _status(pod)
    uid = md.get("uid")
    expect(bool(uid), "pod has no uid")
    expect(not spec.get("nodeName"), f"pod landed on {spec.get('nodeName')}")
    expect(st.get("phase") == "Pending", f"phase {st.get('phase')!r} (want Pending)")
    evidence = []
    for c in st.get("conditions") or []:
        if (
            c.get("type") == "PodScheduled"
            and c.get("status") == "False"
            and c.get("reason") == "Unschedulable"
            and names_untolerated_taint(c.get("message"), key)
        ):
            evidence.append(f"PodScheduled=False/Unschedulable: {c.get('message')}")
    for e in (events or {}).get("items") or []:
        obj = e.get("involvedObject") or {}
        if (
            e.get("reason") == "FailedScheduling"
            and obj.get("kind", "Pod") == "Pod"
            and obj.get("uid") == uid
            and names_untolerated_taint(e.get("message") or e.get("note"), key)
        ):
            evidence.append(f"FailedScheduling event: {e.get('message') or e.get('note')}")
    expect(evidence, f"no scheduler rejection naming untolerated taint {key} for pod uid {uid} (conditions {st.get('conditions')})")
    return evidence[0]


def same_ip(a: object, b: str) -> bool:
    """IP equality across textual forms (e.g. IPv6 compression)."""
    if not isinstance(a, str) or not a:
        return False
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return a == b


# --------------------------------------------------------------------------
# Node ownership.
# --------------------------------------------------------------------------


def default_node_name(run_id: str) -> str:
    return f"{NODE_PREFIX}{run_id}"


def owned_node_uid(node: dict | None, name: str, run_id: str) -> str | None:
    """The UID of `node` iff it is the Node THIS run registered: name matches
    and it carries `rustkube.io/first-pod-run=<run_id>`; else None."""
    if not node:
        return None
    md = _meta(node)
    if md.get("name") != name or not run_id or (md.get("labels") or {}).get(RUN_LABEL_KEY) != run_id:
        return None
    uid = md.get("uid")
    return str(uid) if uid else None


def node_delete_options(uid: str) -> dict:
    expect(bool(uid), "refusing an unconditional Node delete (no UID precondition)")
    return {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid}}


def delete_owned_node(k, wd: "PrivateWorkdir", name: str, run_id: str, uid: str) -> str:
    """Deletes Node `name` ONLY if it still carries this run's label and has
    UID `uid`, and with a `preconditions.uid` DELETE so a Node replaced
    meanwhile (another run, same name) is never touched."""
    expect(NODE_NAME_RE.match(name) is not None, f"bad node name {name!r}")
    current = k.get("node", name)
    if current is None:
        return "already gone"
    got = owned_node_uid(current, name, run_id)
    expect(
        got is not None and got == uid,
        f"refusing to delete node {name}: not ours (run label {RUN_LABEL_KEY}={run_id}, uid {uid}; found uid {_meta(current).get('uid')})",
    )
    body = wd.write_private(f"delete-node-{secrets.token_hex(4)}.json", json.dumps(node_delete_options(uid)).encode())
    k.run("delete", "--raw", f"/api/v1/nodes/{name}", "-f", str(body), timeout=90)
    return f"deleted node {name} uid={uid} (uid precondition)"


def node_manifest(name: str, run_id: str, taint: tuple[str, str, str]) -> dict:
    """The Node the HARNESS creates before the agent starts: the agent's
    registration `create` then hits AlreadyExists and adopts it (rk-kubelet
    `register_node` -> `adopt_node`, which re-asserts labels but never taints,
    so the registration taint is set here)."""
    expect(NODE_NAME_RE.match(name) is not None, f"bad node name {name!r}")
    expect(bool(run_id), "node manifest needs a run id")
    key, value, effect = taint
    return {
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {
            "name": name,
            "labels": {**node_labels(run_id), "kubernetes.io/hostname": name, "kubernetes.io/os": "linux"},
        },
        "spec": {"taints": [{"key": key, "value": value, "effect": effect}]},
    }


def create_owned_node(k, name: str, run_id: str, taint: tuple[str, str, str]) -> str:
    """Creates Node `name` with a plain (non-force) `kubectl create` and
    returns the UID from THAT create response. Fails closed -- nothing is
    recorded -- on AlreadyExists (another process owns the name) or on any
    response that is not exactly the Node we asked for."""
    res = k.run("create", "-f", "-", "-o", "json", stdin=json.dumps(node_manifest(name, run_id, taint)), check=False)
    if res.returncode != 0:
        err = (res.stderr or "").strip()[-600:]
        if "AlreadyExists" in err or "already exists" in err:
            raise CheckFailed(f"refusing: node {name} already exists on the target (created by another process): {err}")
        raise CheckFailed(f"kubectl create node {name} failed ({res.returncode}): {err}")
    try:
        created = json.loads(res.stdout or "")
    except ValueError as e:
        raise CheckFailed(f"kubectl create node {name}: response is not JSON: {e}") from None
    expect(isinstance(created, dict) and created.get("kind") == "Node", f"kubectl create node {name}: not a Node response")
    uid = owned_node_uid(created, name, run_id)
    expect(uid is not None, f"kubectl create node {name}: response is not our Node ({RUN_LABEL_KEY}={run_id}, uid)")
    return str(uid)


def cordon_owned_node(k, name: str, run_id: str, uid: str) -> str:
    """Cordons ONLY the Node this run created: one atomic JSON patch whose
    `test` ops require our UID and run label (a replaced Node fails it)."""
    expect(NODE_NAME_RE.match(name) is not None and bool(uid) and bool(run_id), "refusing an unguarded cordon")
    label_ptr = "/metadata/labels/" + RUN_LABEL_KEY.replace("~", "~0").replace("/", "~1")
    patch = [
        {"op": "test", "path": "/metadata/uid", "value": uid},
        {"op": "test", "path": label_ptr, "value": run_id},
        {"op": "add", "path": "/spec/unschedulable", "value": True},
    ]
    k.run("patch", "node", name, "--type=json", "-p", json.dumps(patch))
    return f"cordoned node {name} uid={uid} (uid + run-label test)"


def cleanup_owned_node(k, wd: "PrivateWorkdir", name: str, run_id: str, uid: str | None) -> str:
    """Cleanup deletes ONLY the Node whose UID this run's create returned.
    Without a recorded creation UID nothing is deleted -- never a UID looked
    up afterwards (a foreign Node may carry our run label once a kubelet
    adopted and relabelled it)."""
    if not uid:
        return f"NOT deleting node {name}: this run never recorded a creation UID for it"
    return delete_owned_node(k, wd, name, run_id, uid)


# --------------------------------------------------------------------------
# Gate-owned CNI network config (mirrors rk-cni's parser, offline).
# --------------------------------------------------------------------------


def cni_conflist() -> dict:
    return {"cniVersion": "1.0.0", "name": CNI_NETWORK_NAME, "plugins": [{"type": "loopback"}]}


def is_cni_candidate_name(name: str) -> bool:
    """rk-cni `is_config_candidate_name`: non-hidden, `.conflist` / `.conf` /
    `.json` with a non-empty stem."""
    return not name.startswith(".") and any(len(name) > len(ext) and name.endswith(ext) for ext in (".conflist", ".conf", ".json"))


def _cni_version_1x(v: object) -> bool:
    """rk-cni `CniVersion::from_str` (exactly three u32 parts) + `is_cni_1x`."""
    if not isinstance(v, str):
        return False
    parts = v.strip().split(".")
    if len(parts) != 3 or not all(p.isdigit() and p.isascii() for p in parts):
        raise CheckFailed(f"invalid CNI version {v!r}")
    return int(parts[0]) == 1 and int(parts[1]) in (0, 1)


def _cni_safe(s: str) -> bool:
    return bool(s) and "/" not in s and "\\" not in s and "\0" not in s


def check_cni_config(raw: str, filename: str) -> str:
    """rk-cni `NetworkConfigList::from_json_str(raw, is_conflist)`: a JSON
    object; `cniVersion` / `cniVersions` offering a 1.0.x / 1.1.x version;
    a non-empty `name` without `/`, `\\`, NUL; a non-empty `plugins` array
    (mandatory for `.conflist`) of objects with a non-empty, path-free `type`
    and boolean `capabilities`. Returns the network name."""
    expect(is_cni_candidate_name(filename), f"{filename!r} is not a CNI config candidate name")
    try:
        obj = json.loads(raw)
    except ValueError as e:
        raise CheckFailed(f"CNI config {filename}: not JSON: {e}") from None
    expect(isinstance(obj, dict), "CNI config root must be a JSON object")
    offered = []
    ver = obj.get("cniVersion")
    if isinstance(ver, str) and ver.strip():
        offered.append(ver.strip())
    if "cniVersions" in obj:
        vs = obj["cniVersions"]
        expect(isinstance(vs, list), "CNI config 'cniVersions' must be an array of strings")
        for v in vs:
            expect(isinstance(v, str) and bool(v.strip()), "CNI config 'cniVersions' entries must be non-empty strings")
            offered.append(v.strip())
    expect(bool(offered), "CNI config missing 'cniVersion' or 'cniVersions'")
    is_1x = [_cni_version_1x(v) for v in offered]  # every offered version must parse
    expect(any(is_1x), f"CNI config offers no 1.0.x/1.1.x version: {offered}")
    name = obj.get("name")
    expect(isinstance(name, str) and bool(name.strip()), "CNI config missing non-empty 'name'")
    expect(_cni_safe(name.strip()), f"invalid CNI network name {name!r}")
    if filename.endswith(".conflist") or "plugins" in obj:
        plugins = obj.get("plugins")
        expect(isinstance(plugins, list), ".conflist missing 'plugins' array")
        expect(bool(plugins), ".conflist 'plugins' array must not be empty")
    else:
        plugins = [obj]
    for i, pl in enumerate(plugins):
        expect(isinstance(pl, dict), f"plugins[{i}] must be a JSON object")
        ty = pl.get("type")
        expect(isinstance(ty, str) and bool(ty.strip()), "plugin config missing non-empty 'type' field")
        expect(_cni_safe(ty.strip()) and ty.strip() not in (".", ".."), f"unsafe CNI plugin type {ty!r}")
        caps = pl.get("capabilities", {})
        expect(isinstance(caps, dict) and all(isinstance(c, bool) for c in caps.values()), f"plugin {ty!r} capabilities")
    return name.strip()


def discover_cni_network(conf_dir: Path) -> str:
    """rk-cni `discover_default_network` (what `CniNetwork::ready()` calls):
    candidates in raw filename byte order, directories skipped, the FIRST
    parseable one wins; no candidate at all / none parseable -> not ready."""
    try:
        names = sorted((n for n in os.listdir(conf_dir) if is_cni_candidate_name(n)), key=os.fsencode)
    except FileNotFoundError:
        names = []
    expect(bool(names), f"no CNI network configured in {conf_dir}: the kubelet network would never be ready")
    first_err = ""
    for n in names:
        path = Path(conf_dir) / n
        if path.is_dir():
            continue
        try:
            expect(path.is_file(), f"CNI config candidate {path} is not a regular file")
            return check_cni_config(path.read_text(encoding="utf-8"), n)
        except (CheckFailed, OSError, ValueError) as e:
            first_err = first_err or f"{n}: {e}"
    raise CheckFailed(f"no usable CNI network config in {conf_dir}: {first_err or 'only directories'}")


def write_cni_config(cni: Path) -> str:
    """Writes the private CNI config into `cni/net.d` (the agent's
    `--cni-conf-dir`) and proves rk-cni discovery would accept it."""
    conf_dir = cni / "net.d"
    for d in (conf_dir, cni / "bin"):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = conf_dir / CNI_CONF_NAME
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(cni_conflist(), indent=2) + "\n")
    net = discover_cni_network(conf_dir)
    expect(net == CNI_NETWORK_NAME, f"CNI discovery picked {net!r}, not {CNI_NETWORK_NAME!r}")
    return f"{path} (network {net}, rk-cni discovery ok)"


# --------------------------------------------------------------------------
# Real runtime observation (/proc + cgroup v2).
# --------------------------------------------------------------------------


def parse_proc_stat(text: str) -> tuple[str, int, int]:
    """(state, ppid, starttime ticks) from /proc/<pid>/stat (comm may hold ')')."""
    idx = text.rfind(")")
    expect(idx >= 0, f"malformed /proc stat {text[:80]!r}")
    fields = text[idx + 1 :].split()
    expect(len(fields) > 19, f"short /proc stat ({len(fields)} fields)")
    return fields[0], int(fields[1]), int(fields[19])


def proc_stat(pid: int, proc_root: Path = Path("/proc")) -> tuple[str, int, int] | None:
    try:
        return parse_proc_stat((proc_root / str(pid) / "stat").read_text(encoding="utf-8", errors="replace"))
    except (OSError, CheckFailed, ValueError):
        return None


def proc_alive(pid: int, starttime: int) -> bool:
    st = proc_stat(pid)
    return st is not None and st[0] not in ("Z", "X") and st[2] == starttime


def raw_container_id(container_id: object) -> str:
    cid = str(container_id or "")
    return cid.split("://", 1)[1] if "://" in cid else ""


def cgroup_binds(cgroup_text: str, pod_uid: str, container_id: str) -> bool:
    """`/proc/<pid>/cgroup` places the process EXACTLY in
    `<parent>/pod-<uid>/ctr-<id>` (rustkube-rt layout, crates/rustkube-rt/src/ids.rs)."""
    raw = raw_container_id(container_id)
    if not pod_uid or not raw:
        return False
    for line in cgroup_text.splitlines():
        parts = line.strip().split(":", 2)
        if len(parts) != 3:
            continue
        segs = [x for x in parts[2].split("/") if x]
        if len(segs) >= 2 and segs[-2] == f"pod-{pod_uid}" and segs[-1] == f"ctr-{raw}":
            return True
    return False


def container_processes(pod_uid: str, container_id: str, proc_root: Path = Path("/proc")) -> list[tuple[int, int, int]]:
    """[(pid, ppid, starttime)] of live processes in the container's cgroup."""
    out = []
    for d in os.listdir(proc_root):
        if not d.isdigit():
            continue
        try:
            cg = (proc_root / d / "cgroup").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not cgroup_binds(cg, pod_uid, container_id):
            continue
        st = proc_stat(int(d), proc_root)
        if st is not None and st[0] not in ("Z", "X"):
            out.append((int(d), st[1], st[2]))
    return sorted(out)


def check_runtime_kill_survival(before: dict, after: dict) -> str:
    """The container survived a `SIGKILL` of rustkube-rt: same Pod UID,
    containerID and restartCount, the SAME container init process (PID +
    starttime, still a child of the same anchor), and rustkube-rt itself was
    replaced (the kill really happened and the anchor respawned it)."""
    for key in ("pod_uid", "container_id", "init_pid", "init_starttime", "anchor_pid", "rt_pid", "rt_starttime"):
        expect(bool(before.get(key)), f"before-kill observation has no {key}")
        expect(bool(after.get(key)), f"after-kill observation has no {key}")
    expect(CONTAINER_ID_RE.match(str(before["container_id"])) is not None, f"containerID {before['container_id']!r}")
    for key in ("pod_uid", "container_id", "init_pid", "init_starttime", "anchor_pid"):
        expect(after[key] == before[key], f"{key} changed across the runtime SIGKILL: {before[key]} -> {after[key]}")
    expect(
        isinstance(before.get("restart_count"), int) and after.get("restart_count") == before["restart_count"],
        f"restartCount {before.get('restart_count')} -> {after.get('restart_count')}",
    )
    expect(
        (after["rt_pid"], after["rt_starttime"]) != (before["rt_pid"], before["rt_starttime"]),
        f"rustkube-rt was not replaced (pid {before['rt_pid']})",
    )
    return (
        f"container pid {before['init_pid']} survived SIGKILL of rustkube-rt pid {before['rt_pid']} "
        f"(respawned as {after['rt_pid']}); containerID {before['container_id']} restartCount {before['restart_count']}"
    )


# --------------------------------------------------------------------------
# Report.
# --------------------------------------------------------------------------


def is_k3s_version(git_version: object) -> bool:
    return isinstance(git_version, str) and K3S_GIT_VERSION_RE.match(git_version) is not None


class Report:
    def __init__(self, target: str, node: str, runtime: str = "fake", server_version: str | None = None) -> None:
        expect(runtime in RUNTIME_MODES, f"unknown runtime {runtime!r}")
        self.target = target
        self.node = node
        self.runtime = runtime
        # The target API server's `/version` gitVersion (None: not observed).
        self.server_version = server_version
        self.stages: list[dict] = []
        self.observations: dict[str, object] = {}

    def status_of(self, name: str) -> str | None:
        for s in self.stages:
            if s["name"] == name:
                return s["status"]
        return None

    def run(self, name: str, fn, *, required: bool = True, needs: tuple[str, ...] = ()) -> bool:
        blocked = [n for n in needs if self.status_of(n) != "pass"]
        if blocked:
            self.stages.append({"name": name, "required": required, "status": "skip", "detail": f"blocked by {blocked}"})
            log(f"SKIP {name}: blocked by {blocked}")
            return False
        t0 = time.monotonic()
        try:
            detail = fn() or ""
            status = "pass"
        except CheckFailed as e:
            detail, status = str(e), "fail"
        except Exception as e:  # noqa: BLE001 -- Interrupted (BaseException) still propagates
            detail, status = f"{type(e).__name__}: {e}", "fail"
        self.stages.append(
            {"name": name, "required": required, "status": status, "detail": str(detail), "secs": round(time.monotonic() - t0, 2)}
        )
        log(f"{status.upper()} {name}: {detail}")
        return status == "pass"

    def skip(self, name: str, reason: str, *, required: bool = False) -> None:
        self.stages.append({"name": name, "required": required, "status": "skip", "detail": reason})
        log(f"SKIP {name}: {reason}")

    def ok(self) -> bool:
        if not any(s["required"] and s["status"] == "pass" for s in self.stages):
            return False
        if any(s["status"] == "fail" for s in self.stages):
            return False
        return not any(s["required"] and s["status"] != "pass" for s in self.stages)

    def qualifying_target(self) -> bool:
        """An isolated K3s reached via `--target kubeconfig` (gitVersion
        `+k3s`). The spawned local RustKube server never qualifies."""
        return self.target in QUALIFYING_TARGETS and is_k3s_version(self.server_version)

    def runtime_survival_verdict(self) -> str:
        """The runtime-SIGKILL survival result on ANY target (kept visible for
        local smoke runs that cannot count): pass / fail / skip / not-run."""
        return self.status_of(RUNTIME_KILL_STAGE) or "not-run"

    def counts_for_gate(self) -> bool:
        """Only a passing run on a GATE-OWNED real runtime, against an
        isolated K3s target, that observed the container survive a `SIGKILL`
        of rustkube-rt counts for the milestone; a fake-runtime smoke run, an
        external runtime, or a local RustKube server never does."""
        return (
            self.runtime == "gate-owned"
            and self.qualifying_target()
            and self.ok()
            and self.runtime_survival_verdict() == "pass"
        )

    def mode(self) -> str:
        if self.runtime == "gate-owned" and self.target == "local":
            return LOCAL_GATE_OWNED_MODE
        return RUNTIME_MODES[self.runtime]

    def milestone_verdict(self) -> str:
        if self.counts_for_gate():
            return "pass"
        if not self.ok():
            return "fail"
        if self.runtime == "gate-owned" and not self.qualifying_target():
            return "not-qualifying-local-target" if self.target == "local" else "not-qualifying-non-k3s-target"
        return "not-qualifying"

    def document(self, exit_code: int) -> dict:
        counts = self.counts_for_gate()
        return {
            "gate": GATE,
            "target": self.target,
            "server_version": self.server_version,
            "qualifying_target": self.qualifying_target(),
            "node": self.node,
            "mode": self.mode(),
            "runtime": self.runtime,
            "runtime_survival_verdict": self.runtime_survival_verdict(),
            "counts_for_gate": counts,
            "milestone_verdict": self.milestone_verdict(),
            "ok": exit_code == 0,
            "exit_code": exit_code,
            "passed": sum(s["status"] == "pass" for s in self.stages),
            "failed": sum(s["status"] == "fail" for s in self.stages),
            "skipped": sum(s["status"] == "skip" for s in self.stages),
            "stages": self.stages,
            "observations": self.observations,
        }


def finish(report: Report, path: str | None) -> int:
    rc = 0 if report.ok() else 1
    doc = report.document(rc)
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if path:
        Path(path).write_text(text, encoding="utf-8")
        back = json.loads(Path(path).read_text(encoding="utf-8"))
        expect(back["ok"] == (rc == 0) and back["exit_code"] == rc, "report / exit code disagree")
        expect(not back["counts_for_gate"] or (rc == 0 and back["mode"] == "gate-owned-runtime"), "report counts a non-qualifying run")
        expect(
            not back["counts_for_gate"]
            or (back["target"] in QUALIFYING_TARGETS and is_k3s_version(back["server_version"]) and back["qualifying_target"] is True),
            "report counts a run against a non-K3s / local target",
        )
        expect(not back["counts_for_gate"] or back["runtime_survival_verdict"] == "pass", "report counts a run without SIGKILL survival")
        expect((back["milestone_verdict"] == "pass") == back["counts_for_gate"], "report verdict / counts_for_gate disagree")
    log(f"summary ({report.target}): {doc['passed']} passed, {doc['failed']} failed, {doc['skipped']} skipped -> exit {rc}")
    note = (
        ""
        if doc["counts_for_gate"]
        else " (does NOT count for the milestone: needs --target kubeconfig on an isolated K3s + --runtime gate-owned + runtime SIGKILL survival)"
    )
    log(
        f"mode {doc['mode']}: milestone verdict {doc['milestone_verdict'].upper()}, counts_for_gate={doc['counts_for_gate']}, "
        f"runtime survival {doc['runtime_survival_verdict']}{note}"
    )
    for s in report.stages:
        if s["status"] != "pass":
            print(f"  - {s['status']} {s['name']}: {s['detail']}", file=sys.stderr, flush=True)
    return rc


# --------------------------------------------------------------------------
# Manifests / kubeconfig (pure).
# --------------------------------------------------------------------------


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def render_node_kubeconfig(
    server: str, ca_pem: bytes, node: str, cert_pem: bytes, key_pem: bytes, tls_server_name: str | None = None
) -> str:
    """The agent's node kubeconfig. Scalars are double-quoted (JSON strings
    are valid YAML), so e.g. an IPv6 `https://[::1]:6443` stays a string; the
    verified `tls-server-name` of the pinned target is preserved."""
    q = json.dumps
    tls = f"    tls-server-name: {q(tls_server_name)}\n" if tls_server_name else ""
    return (
        "apiVersion: v1\n"
        "kind: Config\n"
        "clusters:\n"
        "- name: target\n"
        "  cluster:\n"
        f"    server: {q(server)}\n"
        f"    certificate-authority-data: {b64(ca_pem)}\n"
        f"{tls}"
        "users:\n"
        f"- name: {q(node)}\n"
        "  user:\n"
        f"    client-certificate-data: {b64(cert_pem)}\n"
        f"    client-key-data: {b64(key_pem)}\n"
        "contexts:\n"
        f"- name: {q(node)}\n"
        "  context:\n"
        "    cluster: target\n"
        f"    user: {q(node)}\n"
        f"current-context: {q(node)}\n"
    )


def csr_manifest(name: str, csr_pem: bytes) -> dict:
    return {
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "CertificateSigningRequest",
        "metadata": {"name": name, "labels": {"rustkube.io/gate": GATE}},
        "spec": {
            "request": b64(csr_pem),
            "signerName": KUBELET_SIGNER,
            "expirationSeconds": 3600,
            "usages": ["digital signature", "client auth"],
        },
    }


def pod_manifest(name: str, ns: str, node: str, image: str, *, tolerate: bool, command: list[str] | None) -> dict:
    container: dict = {"name": "app", "image": image}
    if command:
        container["command"] = command
    spec: dict = {
        "hostNetwork": True,
        "nodeSelector": {"kubernetes.io/hostname": node},
        "terminationGracePeriodSeconds": 5,
        "containers": [container],
    }
    if tolerate:
        spec["tolerations"] = [
            {"key": INTEROP_TAINT_KEY, "operator": "Equal", "value": INTEROP_TAINT_VALUE, "effect": INTEROP_TAINT_EFFECT}
        ]
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns, "labels": {"rustkube.io/gate": GATE}}, "spec": spec}


def node_labels(run_id: str) -> dict[str, str]:
    return {**INTEROP_LABELS, RUN_LABEL_KEY: run_id}


def agent_argv(
    rustkube: Path, kubeconfig: Path, node: str, node_ip: str, data_dir: Path, labels: dict[str, str], runtime_args: list[str]
) -> list[str]:
    expect(bool(runtime_args), "agent needs explicit runtime flags")
    argv = [
        str(rustkube),
        "agent",
        "--kubeconfig",
        str(kubeconfig),
        "--node-name",
        node,
        "--node-ip",
        node_ip,
        "--data-dir",
        str(data_dir),
        "--register-with-taints",
        f"{INTEROP_TAINT_KEY}={INTEROP_TAINT_VALUE}:{INTEROP_TAINT_EFFECT}",
        "--node-labels",
        ",".join(f"{k}={v}" for k, v in sorted(labels.items())),
        "--disable-proxy",
    ]
    return argv + runtime_args


def interpreter_flags() -> list[str]:
    f = []
    if sys.flags.optimize == 1:
        f.append("-O")
    elif sys.flags.optimize >= 2:
        f.append("-OO")
    if sys.flags.dont_write_bytecode:
        f.append("-B")
    return f


# --------------------------------------------------------------------------
# Live run.
# --------------------------------------------------------------------------


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def route_ip(host: str, port: int, *, sock_factory=socket.socket, resolve=socket.getaddrinfo) -> str:
    """The node InternalIP default: the source address towards the API server,
    in the API address's family (an IPv6 endpoint gets an AF_INET6 probe; a
    loopback endpoint keeps its loopback family). No packet is sent (UDP
    connect only selects a route)."""
    name = host.strip("[]")
    if name.lower() == "localhost":
        return "127.0.0.1"
    try:
        addr = ipaddress.ip_address(name)
    except ValueError:
        infos = resolve(name, port, 0, socket.SOCK_DGRAM)
        expect(bool(infos), f"cannot resolve API server host {name!r}")
        addr = ipaddress.ip_address(str(infos[0][4][0]).split("%", 1)[0])
    if addr.is_loopback:
        return "::1" if addr.version == 6 else "127.0.0.1"
    family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
    with sock_factory(family, socket.SOCK_DGRAM) as s:
        s.connect((str(addr), port, 0, 0) if family == socket.AF_INET6 else (str(addr), port))
        return str(s.getsockname()[0]).split("%", 1)[0]


def wait_for(desc: str, fn, timeout: float, interval: float = 0.5):
    deadline = time.monotonic() + timeout
    last = ""
    while True:
        try:
            v = fn()
            if v:
                return v
        except CheckFailed as e:
            last = str(e)
        if time.monotonic() >= deadline:
            raise CheckFailed(f"timed out after {timeout:.0f}s waiting for {desc}" + (f": {last}" if last else ""))
        time.sleep(interval)


class Kubectl:
    """kubectl bound to the PINNED target snapshot only (see pin_target):
    ambient KUBECONFIG / KUBERC / ~/.kube are stripped from every call."""

    def __init__(self, binary: str, kubeconfig: Path, home: Path) -> None:
        self.binary = binary
        self.kubeconfig = kubeconfig
        self.env = kubectl_env(home)

    def run(self, *args: str, stdin: str | None = None, check: bool = True, timeout: float = 60) -> subprocess.CompletedProcess:
        cmd = [self.binary, f"--kubeconfig={self.kubeconfig}", "--request-timeout=30s", *args]
        res = subprocess.run(cmd, input=stdin, capture_output=True, text=True, env=self.env, timeout=timeout)
        if check:
            expect(res.returncode == 0, f"kubectl {' '.join(args)} failed ({res.returncode}): {res.stderr.strip()[-600:]}")
        return res

    def get(self, *args: str) -> dict | None:
        res = self.run("get", *args, "-o", "json", check=False)
        if res.returncode != 0:
            expect("NotFound" in res.stderr or "not found" in res.stderr, f"kubectl get {' '.join(args)}: {res.stderr.strip()[-600:]}")
            return None
        return json.loads(res.stdout)

    def apply_json(self, obj: dict) -> None:
        self.run("create", "-f", "-", stdin=json.dumps(obj))


class LocalServer:
    """The shipped `rustkube server --single-node` in agent-join mode with ZERO
    bootstrap tokens (a joining node needs an operator-minted credential, like K3s)."""

    def __init__(self, rustkube: Path, wd: PrivateWorkdir) -> None:
        self.kubeconfig = wd.file("admin.kubeconfig")
        self.port = free_port()
        self.group = ProcGroup(
            "server",
            [
                str(rustkube),
                "server",
                "--single-node",
                "--fake-runtime",
                "--ephemeral",
                "--enable-agent-join",
                "--no-proxy",
                "--data-dir",
                str(wd.file("server")),
                "--kubeconfig",
                str(self.kubeconfig),
                "--bind-addr",
                f"127.0.0.1:{self.port}",
                "--advertise-host",
                "127.0.0.1",
                "--metrics-bind-addr",
                f"127.0.0.1:{free_port()}",
                "--node-name",
                "rk-control-plane",
                "--node-ip",
                "127.0.0.1",
            ],
            wd.file("server.log"),
        )


class GateRuntime:
    """A gate-owned real runtime: `rustkube-anchor --socket <name> --
    rustkube-rt ...` (the anchor holds every container and respawns rt), in a
    per-run cgroup v2 parent that teardown kills (`cgroup.kill`) and removes."""

    def __init__(self, bin_dir: Path, wd: PrivateWorkdir, run_id: str, agent_data: Path) -> None:
        self.bins = {b: bin_dir / b for b in RUNTIME_BINS}
        for b, path in self.bins.items():
            expect(path.is_file() and os.access(path, os.X_OK), f"--runtime gate-owned needs {path} ({b})")
        self.run_dir = wd.file("rt-run")
        # The agent's paths under `--data-dir` (crates/rustkube/src/agent.rs:
        # `kcfg.root_dir = <data-dir>/kubelet`, `log_root = <data-dir>/logs`),
        # wired into rt exactly as `rustkube agent --help` and the shipped
        # managed runtime (crates/rustkube-server-single/src/managed_rt.rs)
        # do: without `--volume-root` rt refuses every volume mount, and K3s
        # injects the `kube-api-access-*` projected volume into every pod.
        self.log_root = agent_data / "logs"
        self.kubelet_root = agent_data / "kubelet"
        self.volume_root = self.kubelet_root / "pods"
        self.cgroup = CGROUP_ROOT / f"rk-first-pod-{run_id}"
        self.anchor_name = f"rk-first-pod-{run_id}"
        self.group = ProcGroup(
            "runtime",
            [
                str(self.bins["rustkube-anchor"]),
                "--socket",
                self.anchor_name,
                "--",
                str(self.bins["rustkube-rt"]),
                "--anchor",
                self.anchor_name,
                "--run-dir",
                str(self.run_dir),
                "--launch",
                str(self.bins["rustkube-launch"]),
                "--log-root",
                str(self.log_root),
                "--volume-root",
                str(self.volume_root),
                "--allow-host-path",
                str(self.kubelet_root),
                "--cgroup-parent",
                str(self.cgroup),
            ],
            wd.file("runtime.log"),
        )
        self.cgroup_created = False

    @property
    def socket(self) -> Path:
        return self.run_dir / "rt.sock"

    @property
    def anchor_pid(self) -> int:
        expect(self.group.running() and self.group.pgid is not None, f"rustkube-anchor not running: {self.group.tail()}")
        return int(self.group.pgid or 0)

    def socket_ready(self) -> bool:
        if not self.socket.exists():
            return False
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
            s.settimeout(1.0)
            try:
                s.connect(str(self.socket))
            except OSError:
                return False
        return True

    def start(self) -> str:
        expect(os.path.isfile(CGROUP_ROOT / "cgroup.controllers"), f"{CGROUP_ROOT} is not a cgroup v2 mount")
        os.mkdir(self.cgroup, 0o755)  # unique per run: never adopt an existing one
        self.cgroup_created = True
        os.mkdir(self.run_dir, 0o700)
        self.log_root.mkdir(parents=True, exist_ok=True)
        # rt pins `--volume-root` (symlink-refusing walk from /) at startup
        # when it exists, else lazily at the first mount; the kubelet's
        # `create_dir_all` accepts an existing directory.
        self.volume_root.mkdir(parents=True, exist_ok=True)
        self.group.start()

        def up() -> bool:
            expect(self.group.running(), f"rustkube-anchor exited: {self.group.tail()}")
            return self.socket_ready() and len(self.rt_pids()) == 1

        wait_for("rustkube-rt socket", up, timeout=60, interval=0.1)
        return f"anchor pid {self.anchor_pid}, rt pid {self.rt_pids()}, socket {self.socket}, cgroup {self.cgroup}"

    def rt_pids(self) -> list[tuple[int, int]]:
        """[(pid, starttime)] of live rustkube-rt children of the anchor."""
        anchor = self.anchor_pid
        want = os.path.realpath(self.bins["rustkube-rt"])
        out = []
        for d in os.listdir("/proc"):
            if not d.isdigit():
                continue
            pid = int(d)
            st = proc_stat(pid)
            if st is None or st[1] != anchor or st[0] in ("Z", "X"):
                continue
            try:
                exe = os.path.realpath(os.readlink(f"/proc/{pid}/exe"))
            except OSError:
                continue
            if exe == want:
                out.append((pid, st[2]))
        return sorted(out)

    def observe(self, pod: dict) -> dict:
        """The real container behind `pod`: its init process (in the exact
        `pod-<uid>/ctr-<id>` cgroup, reparented to OUR anchor) and the rt."""
        md, st = _meta(pod), _status(pod)
        cs = st.get("containerStatuses") or []
        expect(len(cs) == 1, f"want exactly one container status, got {len(cs)}")
        cid, uid = str(cs[0].get("containerID") or ""), str(md.get("uid") or "")
        procs = container_processes(uid, cid)
        anchor = self.anchor_pid
        init = [p for p in procs if p[1] == anchor]
        expect(len(init) == 1, f"want one container init process (child of anchor {anchor}) in pod-{uid}/ctr-{raw_container_id(cid)}, got {procs}")
        rts = self.rt_pids()
        expect(len(rts) == 1, f"want one rustkube-rt under anchor {anchor}, got {rts}")
        return {
            "pod_uid": uid,
            "container_id": cid,
            "restart_count": cs[0].get("restartCount"),
            "init_pid": init[0][0],
            "init_starttime": init[0][2],
            "anchor_pid": anchor,
            "rt_pid": rts[0][0],
            "rt_starttime": rts[0][1],
        }

    def stop(self) -> None:
        self.group.stop(timeout=30)
        if not self.cgroup_created:
            return
        # Containers are reparented to the anchor but live in their own
        # sessions: kill whatever is left in OUR cgroup subtree, then remove it.
        with contextlib.suppress(OSError):
            (self.cgroup / "cgroup.kill").write_text("1\n", encoding="ascii")
        deadline = time.monotonic() + 20
        while os.path.isdir(self.cgroup) and time.monotonic() < deadline:
            for root, dirs, _files in os.walk(self.cgroup, topdown=False):
                for d in dirs:
                    with contextlib.suppress(OSError):
                        os.rmdir(os.path.join(root, d))
            with contextlib.suppress(OSError):
                os.rmdir(self.cgroup)
            if os.path.isdir(self.cgroup):
                time.sleep(0.1)
        if os.path.isdir(self.cgroup):
            log(f"WARNING: could not remove cgroup {self.cgroup}")


def server_git_version(k) -> str | None:
    """The target's `/version` gitVersion (K3s: `v1.31.4+k3s1`); None when
    it cannot be read (the run then never qualifies)."""
    res = k.run("get", "--raw", "/version", check=False)
    if res.returncode != 0:
        return None
    try:
        v = json.loads(res.stdout or "").get("gitVersion")
    except (ValueError, AttributeError):
        return None
    return v if isinstance(v, str) and v else None


def mint_node_credential(k: Kubectl, wd: PrivateWorkdir, openssl: str, node: str, csr_name: str) -> tuple[bytes, bytes]:
    """The K3s operator flow: key + CSR (openssl), `kubectl create` the
    kube-apiserver-client-kubelet CSR, `kubectl certificate approve`, wait for
    the signed certificate and verify its subject."""
    key = wd.file("node.key")
    csr = wd.file("node.csr")
    subprocess.run(
        [openssl, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key)],
        check=True, capture_output=True, timeout=60,
    )
    subprocess.run(
        [openssl, "req", "-new", "-key", str(key), "-subj", f"/O=system:nodes/CN=system:node:{node}", "-out", str(csr)],
        check=True, capture_output=True, timeout=60,
    )
    expect(stat.S_IMODE(os.lstat(key).st_mode) & 0o077 == 0, "node key is group/other readable")
    k.apply_json(csr_manifest(csr_name, csr.read_bytes()))
    k.run("certificate", "approve", csr_name)

    def issued() -> bytes | None:
        obj = k.get("csr", csr_name) or {}
        cert = _status(obj).get("certificate")
        return base64.b64decode(cert) if cert else None

    cert_pem = wait_for(f"CSR {csr_name} issued", issued, timeout=60)
    cert_file = wd.write_private("node.crt", cert_pem)
    subj = subprocess.run(
        [openssl, "x509", "-in", str(cert_file), "-noout", "-subject", "-nameopt", "RFC2253"],
        check=True, capture_output=True, text=True, timeout=60,
    ).stdout
    expect(f"CN=system:node:{node}" in subj and "O=system:nodes" in subj, f"issued subject {subj.strip()!r}")
    return cert_pem, key.read_bytes()


def runtime_flags(args: argparse.Namespace, runtime: "GateRuntime | None", cni: Path) -> list[str]:
    if args.runtime == "fake":
        return ["--fake-runtime"]
    if args.runtime == "external":
        return ["--runtime-socket", str(args.runtime_socket)]
    expect(runtime is not None, "gate-owned runtime missing")
    return [
        "--runtime-socket",
        str(runtime.socket if runtime else ""),
        "--cni-conf-dir",
        str(cni / "net.d"),
        "--cni-bin-dir",
        str(cni / "bin"),
    ]


def run_live(args: argparse.Namespace) -> int:
    os.umask(0o077)
    bin_dir = Path(args.bin_dir).resolve()
    rustkube = bin_dir / "rustkube"
    if not (rustkube.is_file() and os.access(rustkube, os.X_OK)):
        log(f"missing executable {rustkube} (build with run.sh or pass --bin-dir)")
        return 2
    if args.target == "local" and not (bin_dir / "rustkube-server-single").is_file():
        log(f"missing {bin_dir / 'rustkube-server-single'} (sibling of rustkube)")
        return 2
    if args.runtime == "gate-owned":
        missing = [b for b in RUNTIME_BINS if not (bin_dir / b).is_file()]
        if missing:
            log(f"--runtime gate-owned needs {missing} in {bin_dir}")
            return 2
    kubectl = args.kubectl or shutil.which("kubectl")
    openssl = shutil.which("openssl")
    if not kubectl or not openssl:
        log("kubectl and openssl are required")
        return 2
    source: Path | None = None
    if args.target == "kubeconfig":
        try:
            source = check_kubeconfig_path(args.kubeconfig or "")
        except CheckFailed as e:
            log(str(e))
            return 2
    run_id = secrets.token_hex(4)
    node = args.node_name or default_node_name(run_id)
    labels = node_labels(run_id)
    taint = (INTEROP_TAINT_KEY, INTEROP_TAINT_VALUE, INTEROP_TAINT_EFFECT)
    ns = f"rk-first-pod-{run_id}"
    csr_name = f"rk-first-pod-csr-{run_id}"
    report = Report(args.target, node, args.runtime)
    report.observations.update({"run_id": run_id, "run_label": f"{RUN_LABEL_KEY}={run_id}", "namespace": ns})
    if args.runtime != "gate-owned":
        log(f"runtime {args.runtime}: {RUNTIME_MODES[args.runtime]} run -- does NOT count for the milestone")
    with PrivateWorkdir(base=args.work_base, keep=args.keep_workdir) as wd:
        server: LocalServer | None = None
        agent: ProcGroup | None = None
        runtime: GateRuntime | None = None
        k: Kubectl | None = None
        target_ok = False
        state: dict[str, str] = {}
        try:
            if args.target == "local":
                server = LocalServer(rustkube, wd)
                server.group.start()
                source = server.kubeconfig

                def server_kubeconfig() -> dict:
                    expect(server.group.running(), f"server exited: {server.group.tail()}")
                    if not server.kubeconfig.is_file():
                        return {}
                    return read_kubeconfig_view(kubectl, server.kubeconfig, wd.path)

                wait_for("server kubeconfig", server_kubeconfig, timeout=120)
            expect(source is not None, "no target kubeconfig")
            # Pin + validate the target OFFLINE: nothing goes on the network
            # before the snapshot's host, CA and TLS settings are verified.
            try:
                snapshot, target = pin_target(
                    kubectl, source or Path(), wd, args.test_cluster_ack, spawned_locally=server is not None
                )
            except CheckFailed as e:
                log(str(e))
                return 2
            k = Kubectl(kubectl, snapshot, wd.path)
            url, host = target["url"], target["host"]
            report.observations.update(
                {"api_server_host": host, "context": target["context"], "tls_server_name": target["tls_server_name"]}
            )
            if server is not None:

                def server_up() -> bool:
                    expect(server.group.running(), f"server exited: {server.group.tail()}")
                    return k.run("get", "--raw", "/readyz", check=False).returncode == 0

                wait_for("server /readyz", server_up, timeout=120)
            report.server_version = server_git_version(k)
            report.observations["server_version"] = report.server_version
            if args.runtime == "gate-owned" and not report.qualifying_target():
                log(
                    f"target {args.target} (gitVersion {report.server_version!r}) is not an isolated K3s: "
                    "the runtime survival result is reported but does NOT count for the milestone"
                )
            # The harness creates the Node itself (fails closed on
            # AlreadyExists) and records ONLY the UID of that create response.
            try:
                state["node_uid"] = create_owned_node(k, node, run_id, taint)
            except CheckFailed as e:
                log(f"{e} (pick another --node-name); nothing recorded, nothing will be deleted")
                return 2
            report.observations.update({"node_uid": state["node_uid"], "node_created_by": "harness"})
            log(f"created node {node} uid={state['node_uid']} ({RUN_LABEL_KEY}={run_id}, tainted)")
            target_ok = True
            port = urllib.parse.urlsplit(url).port or 443
            node_ip = args.node_ip or route_ip(host, port)
            report.observations["node_ip"] = node_ip
            log(f"target {args.target}: API server {host}:{port}, node {node} ip {node_ip}, run {run_id}")

            def mint() -> str:
                cert, key = mint_node_credential(k, wd, openssl, node, csr_name)
                rendered = render_node_kubeconfig(url, target["ca_pem"], node, cert, key, target["tls_server_name"])
                state["kubeconfig"] = str(wd.write_private("node.kubeconfig", rendered.encode()))
                return "operator-approved kube-apiserver-client-kubelet CSR issued"

            report.run("mint-node-credential", mint)
            agent_data = wd.file("agent")
            cni = wd.file("cni")
            agent_needs: tuple[str, ...] = ("mint-node-credential",)
            if args.runtime == "gate-owned":
                runtime = GateRuntime(bin_dir, wd, run_id, agent_data)
                # Without a discoverable CNI network the kubelet publishes
                # Ready=False forever and the SIGKILL stage is unreachable.
                report.run("cni-config", lambda: write_cni_config(cni))
                report.run("runtime-start", runtime.start)
                agent_needs += ("cni-config", "runtime-start")
            agent = ProcGroup(
                "agent",
                agent_argv(
                    rustkube,
                    Path(state.get("kubeconfig", "missing")),
                    node,
                    node_ip,
                    agent_data,
                    labels,
                    runtime_flags(args, runtime, cni),
                ),
                wd.file("agent.log"),
            )

            def start_agent() -> str:
                offset = agent.log_size()
                agent.start()

                def joined() -> bool:
                    expect(agent.running(), f"agent exited {agent.proc.returncode if agent.proc else '?'}: {agent.tail()}")
                    return f"node {node} joined" in agent.output_since(offset)

                wait_for("agent joined", joined, timeout=90)
                return "rustkube agent --kubeconfig joined"

            report.run("agent-start", start_agent, needs=agent_needs)

            def get_node() -> dict:
                n = k.get("node", node)
                expect(n is not None, f"node {node} not found")
                return n

            def our_node() -> dict:
                n = get_node()
                got = owned_node_uid(n, node, run_id)
                expect(
                    got is not None and got == state["node_uid"],
                    f"node {node} is not the one this run created (uid {_meta(n).get('uid')}, want {state['node_uid']})",
                )
                return n

            def registered() -> str:
                # The agent adopted OUR Node (AlreadyExists -> adopt) and
                # posted its status (nodeInfo, endpoints, capacity).
                detail = wait_for(
                    "agent adopted node + posted status",
                    lambda: check_node_registered(our_node(), node, labels, taint),
                    timeout=60,
                )
                return f"adopted harness-created node; {detail}"

            report.run("node-registered", registered, needs=("agent-start",))
            report.run(
                "node-ready",
                lambda: wait_for("node Ready", lambda: check_node_ready(get_node(), node_ip), timeout=args.timeout),
                needs=("node-registered",),
            )

            def get_lease() -> dict:
                lease = k.get("lease", node, "-n", "kube-node-lease")
                expect(lease is not None, "lease not found")
                return lease

            def lease_renewal() -> str:
                def valid_lease() -> dict:
                    lease = get_lease()
                    check_lease(lease, node, state["node_uid"])
                    return lease

                first = wait_for("lease", valid_lease, timeout=60)
                return wait_for(
                    "lease renewal",
                    lambda: check_lease_renewed(first, get_lease(), node, state["node_uid"]),
                    timeout=60,
                    interval=1.0,
                )

            report.run("lease-renewal", lease_renewal, needs=("node-ready",))

            image = args.image or (STREAMING_IMAGE if args.check_streaming else DEFAULT_IMAGE)
            command = ["sh", "-c", "echo rk-first-pod-ready; exec sleep 3600"] if args.check_streaming else None

            def get_pod(name: str) -> dict:
                p = k.get("pod", name, "-n", ns)
                expect(p is not None, f"pod {ns}/{name} not found")
                return p

            def pod_ready() -> str:
                k.apply_json({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": {"rustkube.io/gate": GATE}}})
                wait_for("default ServiceAccount", lambda: k.get("serviceaccount", "default", "-n", ns), timeout=60)
                k.apply_json(pod_manifest(POD_NAME, ns, node, image, tolerate=True, command=command))
                detail = wait_for("pod Ready", lambda: check_pod_ready(get_pod(POD_NAME), node, node_ip), timeout=args.timeout)
                p = get_pod(POD_NAME)
                state["pod_uid"] = _meta(p)["uid"]
                state["container_ids"] = json.dumps([c.get("containerID") for c in _status(p).get("containerStatuses") or []])
                if runtime is not None:
                    obs = runtime.observe(p)
                    report.observations["container"] = obs
                    detail += f"; real container init pid {obs['init_pid']} in pod-{obs['pod_uid']}"
                return detail

            report.run("pod-ready", pod_ready, needs=("node-ready",))
            report.run(
                "pod-kubelet-events",
                lambda: wait_for(
                    "kubelet events",
                    lambda: check_kubelet_events(k.get("events", "-n", ns) or {}, POD_NAME),
                    timeout=60,
                ),
                needs=("pod-ready",),
            )

            def taint_rejection() -> str:
                return check_taint_rejection(get_pod(INTOLERANT_POD_NAME), k.get("events", "-n", ns) or {}, INTEROP_TAINT_KEY)

            def taint_repels() -> str:
                k.apply_json(pod_manifest(INTOLERANT_POD_NAME, ns, node, image, tolerate=False, command=command))
                detail = wait_for("scheduler rejection naming the taint", taint_rejection, timeout=args.timeout)
                time.sleep(args.intolerant_wait)
                taint_rejection()
                return detail

            report.run("taint-repels-intolerant-pod", taint_repels, needs=("pod-ready",))

            if args.check_streaming:

                def streaming() -> str:
                    logs = k.run("logs", POD_NAME, "-n", ns, timeout=60)
                    expect("rk-first-pod-ready" in logs.stdout, f"kubectl logs: {logs.stdout[-300:]!r}")
                    ex = k.run("exec", POD_NAME, "-n", ns, "--", "sh", "-c", "echo exec-ok", timeout=60)
                    expect(ex.stdout.strip() == "exec-ok", f"kubectl exec: {ex.stdout!r}")
                    return "kubectl logs + exec through the API server"

                report.run("logs-exec", streaming, needs=("pod-ready",))
            else:
                report.skip("logs-exec", "not requested (--check-streaming; needs the agent kubelet HTTPS listener)")

            def restart() -> str:
                before = runtime.observe(get_pod(POD_NAME)) if runtime is not None else None
                rc = agent.stop(timeout=45)
                expect(rc == 0 and not agent.forced, f"agent SIGTERM exit {rc} (forced={agent.forced}); want clean 0")
                lease_before = get_lease()
                start_agent()
                wait_for("node Ready after restart", lambda: check_node_ready(our_node(), node_ip), timeout=args.timeout)
                wait_for(
                    "lease renewal after restart",
                    lambda: check_lease_renewed(lease_before, get_lease(), node, state["node_uid"]),
                    timeout=60,
                    interval=1.0,
                )
                detail = wait_for(
                    "pod Ready after restart",
                    lambda: check_pod_ready(get_pod(POD_NAME), node, node_ip, uid=state["pod_uid"]),
                    timeout=args.timeout,
                )
                if args.runtime != "fake":
                    ids = json.dumps([c.get("containerID") for c in _status(get_pod(POD_NAME)).get("containerStatuses") or []])
                    expect(ids == state["container_ids"], f"containers restarted across a kubelet restart: {state['container_ids']} -> {ids}")
                if runtime is not None and before is not None:
                    after = runtime.observe(get_pod(POD_NAME))
                    for key in ("container_id", "init_pid", "init_starttime", "restart_count"):
                        expect(after[key] == before[key], f"{key} changed across the agent restart: {before[key]} -> {after[key]}")
                    detail += f"; container pid {after['init_pid']} untouched"
                return "clean SIGTERM exit 0, rejoined; " + detail

            report.run("agent-restart", restart, needs=("pod-ready", "lease-renewal"))

            def runtime_kill() -> str:
                rt = runtime
                if rt is None:
                    raise CheckFailed("no gate-owned runtime")
                p = get_pod(POD_NAME)
                check_pod_ready(p, node, node_ip, uid=state["pod_uid"])
                before = rt.observe(p)
                os.kill(before["rt_pid"], signal.SIGKILL)
                wait_for(
                    "SIGKILLed rustkube-rt gone",
                    lambda: not proc_alive(before["rt_pid"], before["rt_starttime"]),
                    timeout=30,
                    interval=0.05,
                )

                def respawned() -> bool:
                    rts = rt.rt_pids()
                    return len(rts) == 1 and rts[0] != (before["rt_pid"], before["rt_starttime"]) and rt.socket_ready()

                wait_for("rustkube-rt respawned by the anchor", respawned, timeout=60, interval=0.1)
                time.sleep(args.runtime_settle)
                wait_for("node Ready after rt kill", lambda: check_node_ready(get_node(), node_ip), timeout=args.timeout)
                wait_for(
                    "pod Ready after rt kill",
                    lambda: check_pod_ready(get_pod(POD_NAME), node, node_ip, uid=state["pod_uid"]),
                    timeout=args.timeout,
                )
                after = rt.observe(get_pod(POD_NAME))
                report.observations["runtime_sigkill"] = {"before": before, "after": after}
                return check_runtime_kill_survival(before, after)

            if runtime is not None:
                report.run(RUNTIME_KILL_STAGE, runtime_kill, needs=("pod-ready", "agent-restart"))
            else:
                report.skip(
                    RUNTIME_KILL_STAGE,
                    f"{RUNTIME_MODES[args.runtime]}: no gate-owned rustkube-rt to SIGKILL (run does not count for the milestone)",
                )

            def drain_deregister() -> str:
                cordon_owned_node(k, node, run_id, state["node_uid"])
                n = our_node()
                expect((n.get("spec") or {}).get("unschedulable") is True, "cordon did not stick")
                k.run("delete", "pod", "--all", "-n", ns, "--wait=true", "--timeout=120s", timeout=150)
                left = (k.get("pods", "-n", ns) or {}).get("items") or []
                expect(not left, f"pods left after delete: {[_meta(p).get('name') for p in left]}")
                rc = agent.stop(timeout=45)
                expect(rc == 0 and not agent.forced, f"agent SIGTERM exit {rc} (forced={agent.forced}); want clean 0")
                deleted = delete_owned_node(k, wd, node, run_id, state["node_uid"])
                wait_for("node deleted", lambda: k.get("node", node) is None, timeout=60)
                time.sleep(3)
                expect(k.get("node", node) is None, "node came back after deregistration")
                gone = False
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline and not gone:
                    gone = k.get("lease", node, "-n", "kube-node-lease") is None
                    if not gone:
                        time.sleep(1)
                report.observations["lease_garbage_collected"] = gone
                return f"cordoned, pods terminated by the kubelet, agent stopped, {deleted}"

            report.run("drain-deregister", drain_deregister, needs=("agent-restart",))
        finally:
            if agent is not None:
                agent.stop(timeout=30)
            if k is not None and target_ok:
                cleanup = [
                    ("delete", "namespace", ns, "--ignore-not-found", "--wait=false"),
                    ("delete", "csr", csr_name, "--ignore-not-found"),
                ]
                for args_ in cleanup:
                    with contextlib.suppress(Exception):
                        k.run(*args_, check=False, timeout=60)
            if k is not None and state.get("node_uid"):
                # Only the Node whose UID THIS run's create returned (run
                # label re-checked), only with a UID-precondition delete.
                try:
                    log(f"cleanup: {cleanup_owned_node(k, wd, node, run_id, state.get('node_uid'))}")
                except Exception as e:  # noqa: BLE001 -- best-effort cleanup, never masks the verdict
                    log(f"cleanup: node {node}: {e}")
            if runtime is not None:
                runtime.stop()
            if server is not None:
                rc = server.group.stop(timeout=60)
                report.observations["server_exit"] = rc
                if report.stages:
                    report.run(
                        "server-clean-shutdown",
                        lambda: expect(rc == 0 and not server.group.forced, f"server exit {rc}") or "exit 0",
                    )
            if not report.ok():
                for g in (agent, runtime.group if runtime else None, server.group if server else None):
                    if g is not None:
                        print(f"--- {g.label} log tail ---\n{g.tail()}", file=sys.stderr, flush=True)
    if wd.cleanup_warnings:
        report.observations["workdir_cleanup_warnings"] = list(wd.cleanup_warnings)
    return finish(report, args.report)


# --------------------------------------------------------------------------
# Self-test.
# --------------------------------------------------------------------------

SLEEPER = "import subprocess, time; subprocess.Popen(['sleep', '600']); time.sleep(600)"


def _sigterm_child(pidfile: str) -> int:
    """Child-harness half of the SIGTERM self-test."""
    install_signal_handlers()
    try:
        with PrivateWorkdir() as wd:
            g = ProcGroup("sleeper", [sys.executable, "-c", SLEEPER], wd.file("sleeper.log")).start()
            wait_for("sleeper grandchild", lambda: len(group_members(g.pgid or 0)) >= 2, timeout=20, interval=0.05)
            tmp = Path(pidfile + ".tmp")
            tmp.write_text(f"{g.pgid} {wd.path}\n", encoding="utf-8")
            os.replace(tmp, pidfile)
            time.sleep(600)
        return 0
    except Interrupted as e:
        return 128 + e.signum
    finally:
        teardown_all()


def _self_test_sigterm_teardown(wd: PrivateWorkdir) -> None:
    # In-process: a group with a grandchild is fully reaped by stop().
    g = ProcGroup("sleeper", [sys.executable, "-c", SLEEPER], wd.file("inproc.log")).start()
    wait_for("grandchild", lambda: len(group_members(g.pgid or 0)) >= 2, timeout=20, interval=0.05)
    pgid = g.pgid or 0
    rc = g.stop(timeout=10)
    expect(rc == -signal.SIGTERM and not g.forced, f"leader rc {rc} forced={g.forced}: SIGTERM did not reach the group")
    expect(not group_members(pgid), f"live group members after stop: {group_members(pgid)}")
    expect(pgid not in _CHILDREN, "stopped group still registered")
    # A real child harness (same interpreter flags) gets SIGTERM: it must tear
    # down its process group, remove its private workdir and exit 128+15.
    pidfile = wd.file("child.pid")
    child = subprocess.Popen(
        [sys.executable, *interpreter_flags(), os.path.abspath(__file__), "--self-test-sigterm-child", str(pidfile)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    try:
        wait_for("child harness ready", lambda: pidfile.is_file(), timeout=30, interval=0.05)
        pgid_s, child_wd = pidfile.read_text(encoding="utf-8").split()
        expect(len(group_members(int(pgid_s))) >= 2, "child's group not running")
        expect(os.path.isdir(child_wd), "child workdir missing")
        child.send_signal(signal.SIGTERM)
        out, _ = child.communicate(timeout=60)
        expect(child.returncode == 128 + signal.SIGTERM, f"child exit {child.returncode}: {out!r}")
        wait_for("child group gone", lambda: not group_members(int(pgid_s)), timeout=10, interval=0.05)
        expect(not os.path.lexists(child_wd), f"child workdir {child_wd} not removed on SIGTERM")
    finally:
        if child.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=10)


def _self_test_workdir() -> None:
    base = os.path.realpath(tempfile.gettempdir())
    with PrivateWorkdir() as wd:
        p = wd.path
        expect(str(p).startswith(base + os.sep), f"workdir {p} not under TMPDIR {base}")
        expect(stat.S_IMODE(os.lstat(p).st_mode) == 0o700, "workdir mode is not 0700")
        f = wd.write_private("secret.key", b"k")
        expect(stat.S_IMODE(os.lstat(f).st_mode) == 0o600, "private file mode is not 0600")
        for bad in ("../escape", "/etc/passwd", "a/../../b", ".", ""):
            try:
                wd.file(bad)
            except CheckFailed:
                continue
            raise CheckFailed(f"confined() accepted {bad!r}")
        os.symlink("/", p / "link")
        for bad in ("link", "link/etc/passwd"):
            try:
                wd.file(bad)
            except CheckFailed:
                continue
            raise CheckFailed(f"confined() followed symlink {bad!r}")
        try:
            wd.write_private("secret.key", b"again")
            raise CheckFailed("write_private overwrote an existing file")
        except FileExistsError:
            pass
        outside = PrivateWorkdir()
        outside.path = Path(base)
        try:
            outside.remove()
            raise CheckFailed("remove() accepted the TMPDIR root")
        except CheckFailed as e:
            expect("refusing" in str(e), str(e))
    expect(not os.path.lexists(p), "workdir not removed")


def _self_test_mountinfo() -> None:
    raw = b"\n".join(
        [
            b"22 1 0:21 / /t rw,nosuid shared:1 - tmpfs tmpfs rw",
            b"30 22 0:30 / /t/rk-wd rw - tmpfs t rw",
            b"31 30 0:31 / /t/rk-wd/agent/kubelet/pods/u1/volumes/kubernetes.io~projected/kube-api-access-x rw shared:5 master:2 - tmpfs tmpfs rw",
            b"32 30 0:4 net:[1] /t/rk-wd/rt-run/sandboxes/s1/ipc rw - nsfs nsfs rw",
            b"33 22 0:32 / /t/rk-wdx/evil rw - tmpfs t rw",
            b"34 30 0:33 / /t/rk-wd/with\\040space rw - tmpfs t rw",
            b"35 32 0:4 ipc:[2] /t/rk-wd/rt-run/sandboxes/s1/ipc rw - nsfs nsfs rw",
            b"36 30 0:34 / /t/rk-wd/a/../../etc rw - tmpfs t rw",
            b"garbage line",
            b"37 1 0:35 / /etc rw - tmpfs t rw",
            b"",
        ]
    )
    pts = mountinfo_mountpoints(raw)
    expect(len(pts) == 9 and b"/t/rk-wd/with space" in pts, f"mountinfo_mountpoints {pts}")
    got = mounts_strictly_under(b"/t/rk-wd", raw)
    want = [
        b"/t/rk-wd/agent/kubelet/pods/u1/volumes/kubernetes.io~projected/kube-api-access-x",
        b"/t/rk-wd/rt-run/sandboxes/s1/ipc",
        b"/t/rk-wd/rt-run/sandboxes/s1/ipc",
        b"/t/rk-wd/with space",
    ]
    expect(got == want, f"mounts_strictly_under (deepest first, stacked twice, no root/sibling/dotdot/outside) {got}")
    for bad_root in (b"/", b"", b"t/rk-wd", b"/t/rk-wd/"):
        expect(not mounts_strictly_under(bad_root, raw), f"mounts_strictly_under accepted root {bad_root!r}")


def _self_test_detach_mounts(wd: PrivateWorkdir) -> None:
    root = wd.file("mnt-root")
    (root / "a" / "b").mkdir(parents=True)
    (root / "c").mkdir()
    os.symlink("/", root / "link")
    rb = os.fsencode(root)

    def fake(table: list[bytes], calls: list[bytes], rc_fail: int = 0):
        def mountinfo() -> bytes:
            return b"".join(b"%d 1 0:1 / %s rw - tmpfs t rw\n" % (i + 10, m) for i, m in enumerate(table))

        def umount(mp: bytes) -> int:
            calls.append(mp)
            if rc_fail:
                return rc_fail
            for i in range(len(table) - 1, -1, -1):  # the topmost mount at mp
                if table[i] == mp:
                    del table[i]
                    return 0
            return errno.EINVAL

        return mountinfo, umount

    # Deepest first, stacked mounts popped one by one, never root / outside.
    table = [b"/", b"/etc", rb, rb + b"/a", rb + b"/a/b", rb + b"/c", rb + b"/c", rb + b"x"]
    calls: list[bytes] = []
    mi, um = fake(table, calls)
    clear, warns = detach_mounts_under(root, mountinfo=mi, umount=um)
    expect(clear and not warns, f"detach_mounts_under: clear={clear} {warns}")
    expect(calls[:4] == [rb + b"/a/b", rb + b"/c", rb + b"/c", rb + b"/a"], f"detach order (deepest, then topmost first) {calls}")
    expect(table == [b"/", b"/etc", rb, rb + b"x"], f"touched outside the workdir: {table}")
    # A mount reached through a symlink is never unmounted (and blocks rmtree).
    table, calls = [rb + b"/link/etc", rb + b"/c"], []
    mi, um = fake(table, calls)
    clear, warns = detach_mounts_under(root, mountinfo=mi, umount=um)
    expect(not clear and calls == [rb + b"/c"], f"symlinked mount point: clear={clear} calls={calls}")
    expect(any("symlink" in w for w in warns) and any("still under" in w for w in warns), f"symlink warnings {warns}")
    # Unprivileged: EPERM is recorded, one pass only, never raises.
    table, calls = [rb + b"/a", rb + b"/c"], []
    mi, um = fake(table, calls, rc_fail=errno.EPERM)
    clear, warns = detach_mounts_under(root, mountinfo=mi, umount=um)
    expect(not clear and len(calls) == 2 and any(os.strerror(errno.EPERM) in w for w in warns), f"EPERM: {clear} {calls} {warns}")
    # Unreadable mountinfo fails safe.
    clear, warns = detach_mounts_under(root, mountinfo=lambda: None, umount=um)
    expect(not clear and warns, "unreadable mountinfo reported clear")
    # Real /proc + real umount2 (no mounts in a fresh workdir; a plain dir is
    # not a mount point, so umount2 fails cleanly as root or not).
    if read_mountinfo() is not None:
        clear, warns = detach_mounts_under(root)
        expect(clear and not warns, f"real mountinfo: {clear} {warns}")
    rc = _umount2_detach(os.fsencode(root / "c"))
    expect(rc in (errno.EINVAL, errno.EPERM, errno.ENOSYS), f"umount2 on a plain dir: {rc}")


def _self_test_workdir_cleanup() -> None:
    # Lingering mounts: the tree is left in place, recorded, never raised.
    pw = PrivateWorkdir()
    with pw:
        pw._detach = lambda p: (False, ["1 mount(s) still under it"])
        (pw.path / "x").write_bytes(b"x")
    expect(os.path.isdir(pw.path), "workdir with lingering mounts was rmtree'd")
    expect(any("left in place" in w for w in pw.cleanup_warnings), f"cleanup warnings {pw.cleanup_warnings}")
    pw._detach = detach_mounts_under
    expect(pw.remove() == [] and not os.path.lexists(pw.path), "workdir not removed once the mounts are gone")
    # EBUSY from rmtree is recorded, never raised (the JSON report still emits).
    pw = PrivateWorkdir()

    def busy(p: object) -> None:
        raise OSError(errno.EBUSY, os.strerror(errno.EBUSY), str(p))

    with pw:
        pw._rmtree = busy
    expect(any("rmtree" in w and os.strerror(errno.EBUSY) in w for w in pw.cleanup_warnings), f"EBUSY: {pw.cleanup_warnings}")
    pw._rmtree = shutil.rmtree
    expect(pw.remove() == [] and not os.path.lexists(pw.path), "workdir not removed after EBUSY cleared")
    # A refusal inside __exit__ is recorded too (and still raises from remove()).
    pw = PrivateWorkdir()
    with pw:
        real = pw.path
        pw.path = Path(pw.base)
    expect(any("refusing" in w for w in pw.cleanup_warnings), f"refusal not recorded: {pw.cleanup_warnings}")
    pw.path = real
    pw.remove()
    expect(not os.path.lexists(real), "workdir not removed")
    # The body's exception is never replaced by a cleanup failure.
    pw = PrivateWorkdir()
    try:
        with pw:
            pw._rmtree = busy
            raise KeyError("body")
    except KeyError:
        pass
    pw._rmtree = shutil.rmtree
    pw.remove()


def _self_test_gate_runtime_argv(wd: PrivateWorkdir) -> None:
    bin_dir = wd.file("fake-bin")
    bin_dir.mkdir()
    for b in RUNTIME_BINS:
        f = bin_dir / b
        f.write_bytes(b"#!/bin/sh\nexit 1\n")
        f.chmod(0o700)
    agent_data = wd.file("agent")
    rt = GateRuntime(bin_dir, wd, "r1", agent_data)
    argv = rt.group.argv

    def flag(name: str) -> str:
        expect(argv.count(name) == 1, f"rt argv needs exactly one {name}: {argv}")
        return argv[argv.index(name) + 1]

    # `rustkube agent --data-dir D` keeps kubelet pod volumes in D/kubelet/pods
    # (kcfg.root_dir = D/kubelet) and container logs in D/logs.
    aargv = agent_argv(Path("/bin/rustkube"), Path("/w/k"), "n1", "10.0.0.7", agent_data, node_labels("r1"), ["--runtime-socket", "s"])
    data_dir = Path(aargv[aargv.index("--data-dir") + 1])
    vroot = flag("--volume-root")
    expect(vroot == str(data_dir / "kubelet" / "pods"), f"--volume-root {vroot} != <data-dir>/kubelet/pods")
    expect(vroot == os.path.normpath(vroot) and os.path.isabs(vroot) and vroot != "/", f"--volume-root {vroot} not normalized")
    expect(flag("--allow-host-path") == str(data_dir / "kubelet"), f"--allow-host-path {argv}")
    expect(flag("--log-root") == str(data_dir / "logs"), f"--log-root {argv}")
    expect(argv.index("--volume-root") > argv.index(str(bin_dir / "rustkube-rt")), "--volume-root must go to rustkube-rt, not the anchor")


def _good_fixtures() -> tuple[dict, dict, dict, dict, dict, dict]:
    node = {
        "metadata": {
            "name": "n1",
            "uid": "u-node",
            "labels": {"kubernetes.io/hostname": "n1", "kubernetes.io/os": "linux", "rustkube.io/interop": "k3s"},
        },
        "spec": {"taints": [{"key": INTEROP_TAINT_KEY, "value": INTEROP_TAINT_VALUE, "effect": INTEROP_TAINT_EFFECT}]},
        "status": {
            "conditions": [
                {"type": t, "status": "False"} for t in ("MemoryPressure", "DiskPressure", "PIDPressure")
            ]
            + [{"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-06T00:00:00Z"}],
            "addresses": [{"type": "InternalIP", "address": "10.0.0.7"}, {"type": "Hostname", "address": "n1"}],
            "nodeInfo": {"kubeletVersion": "v1.33.0-rustkube", "containerRuntimeVersion": "rustkube-rt://0.0.1"},
            "daemonEndpoints": {"kubeletEndpoint": {"Port": 10250}},
            "capacity": {"cpu": "2", "memory": "4Gi", "pods": "110"},
        },
    }
    owner = [{"apiVersion": "v1", "kind": "Node", "name": "n1", "uid": "u-node"}]
    lease0 = {
        "metadata": {"name": "n1", "namespace": "kube-node-lease", "ownerReferences": owner},
        "spec": {"holderIdentity": "n1", "leaseDurationSeconds": 40, "renewTime": "2026-12-06T00:00:00.000000Z"},
    }
    lease1 = json.loads(json.dumps(lease0))
    lease1["spec"]["renewTime"] = "2026-12-06T00:00:10.250000Z"
    pod = {
        "metadata": {"name": "p", "uid": "u-pod"},
        "spec": {"nodeName": "n1", "hostNetwork": True, "containers": [{"name": "app"}]},
        "status": {
            "phase": "Running",
            "conditions": [{"type": t, "status": "True"} for t in ("Initialized", "ContainersReady", "Ready", "PodScheduled")],
            "hostIP": "10.0.0.7",
            "hostIPs": [{"ip": "10.0.0.7"}],
            "podIP": "10.0.0.7",
            "podIPs": [{"ip": "10.0.0.7"}],
            "startTime": "2026-12-06T00:00:01Z",
            "qosClass": "BestEffort",
            "containerStatuses": [
                {"name": "app", "ready": True, "started": True, "state": {"running": {}}, "containerID": "rustkube://abc-0"}
            ],
        },
    }
    events = {
        "items": [
            {"involvedObject": {"name": "p"}, "source": {"component": "kubelet"}, "reason": "Started"},
            {"involvedObject": {"name": "p"}, "source": {"component": "default-scheduler"}, "reason": "Scheduled"},
        ]
    }
    upstream_msg = (
        "0/2 nodes are available: 1 node(s) didn't match Pod's node affinity/selector, "
        f"1 node(s) had untolerated taint {{{INTEROP_TAINT_KEY}: {INTEROP_TAINT_VALUE}}}. preemption: 0/2 nodes are available."
    )
    pending = {
        "metadata": {"name": "q", "uid": "u-q"},
        "spec": {"nodeName": ""},
        "status": {
            "phase": "Pending",
            "conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable", "message": upstream_msg}],
        },
    }
    return node, lease0, lease1, pod, events, pending


def _mutated(obj: dict, path: list, value: object) -> dict:
    o = json.loads(json.dumps(obj))
    cur = o
    for p in path[:-1]:
        cur = cur[p]
    if value is _DELETE:
        del cur[path[-1]]
    else:
        cur[path[-1]] = value
    return o


_DELETE = object()


def _self_test_validators() -> None:
    node, lease0, lease1, pod, events, pending = _good_fixtures()
    upstream_msg = pending["status"]["conditions"][0]["message"]
    taint = (INTEROP_TAINT_KEY, INTEROP_TAINT_VALUE, INTEROP_TAINT_EFFECT)
    validators = {
        "registered": lambda n: check_node_registered(n, "n1", INTEROP_LABELS, taint),
        "ready": lambda n: check_node_ready(n, "10.0.0.7"),
        "lease": lambda pair: check_lease_renewed(pair[0], pair[1], "n1", "u-node"),
        "pod": lambda p: check_pod_ready(p, "n1", "10.0.0.7", uid="u-pod"),
        "events": lambda e: check_kubelet_events(e, "p"),
        "unscheduled": lambda pair: check_taint_rejection(pair[0], pair[1], INTEROP_TAINT_KEY),
        "runtime-kill": lambda pair: check_runtime_kill_survival(pair[0], pair[1]),
    }
    rt_before = {
        "pod_uid": "u-pod",
        "container_id": "rustkube://abc-0",
        "restart_count": 0,
        "init_pid": 4242,
        "init_starttime": 777,
        "anchor_pid": 100,
        "rt_pid": 101,
        "rt_starttime": 500,
    }
    rt_after = {**rt_before, "rt_pid": 202, "rt_starttime": 900}
    good = {
        "registered": node,
        "ready": node,
        "lease": (lease0, lease1),
        "pod": pod,
        "events": events,
        "unscheduled": (pending, {}),
        "runtime-kill": (rt_before, rt_after),
    }
    for name, fn in validators.items():
        fn(good[name])
        empty = ({}, {}) if name in ("lease", "unscheduled", "runtime-kill") else {}
        try:
            fn(empty)
        except CheckFailed:
            pass
        else:
            raise CheckFailed(f"validator {name} accepted an empty object (vacuous)")
    ready_conds = node["status"]["conditions"]
    bad_cases = {
        "registered": [
            _mutated(node, ["spec", "taints"], []),
            _mutated(node, ["spec", "taints", 0, "effect"], "NoExecute"),
            _mutated(node, ["metadata", "labels", "rustkube.io/interop"], _DELETE),
            _mutated(node, ["metadata", "labels", "kubernetes.io/hostname"], "other"),
            _mutated(node, ["status", "nodeInfo", "containerRuntimeVersion"], "containerd://2"),
            _mutated(node, ["status", "daemonEndpoints", "kubeletEndpoint", "Port"], 0),
            _mutated(node, ["metadata", "name"], "n2"),
        ],
        "ready": [
            _mutated(node, ["status", "conditions", len(ready_conds) - 1, "status"], "False"),
            _mutated(node, ["status", "conditions"], ready_conds[:-1]),
            _mutated(node, ["status", "conditions"], ready_conds + [ready_conds[-1]]),
            _mutated(node, ["status", "conditions", 0, "status"], "True"),
            _mutated(node, ["spec", "taints"], [{"key": "node.kubernetes.io/not-ready", "effect": "NoSchedule"}]),
            _mutated(node, ["status", "addresses"], [{"type": "InternalIP", "address": "10.0.0.8"}]),
        ],
        "lease": [
            (lease0, lease0),
            (lease1, lease0),
            (lease0, _mutated(lease1, ["spec", "renewTime"], "2026-12-06T00:00:10Z")),
            (lease0, _mutated(lease1, ["spec", "renewTime"], "2026-12-06T00:00:10.25Z")),
            (lease0, _mutated(lease1, ["spec", "holderIdentity"], "n2")),
            (lease0, _mutated(lease1, ["spec", "leaseDurationSeconds"], 0)),
            (lease0, _mutated(lease1, ["metadata", "ownerReferences", 0, "uid"], "stale")),
            (lease0, _mutated(lease1, ["metadata", "namespace"], "default")),
        ],
        "pod": [
            _mutated(pod, ["status", "phase"], "Pending"),
            _mutated(pod, ["status", "conditions", 2, "status"], "False"),
            _mutated(pod, ["spec", "nodeName"], "n2"),
            _mutated(pod, ["metadata", "uid"], "u-recreated"),
            _mutated(pod, ["status", "hostIP"], "10.0.0.8"),
            _mutated(pod, ["status", "hostIPs"], []),
            _mutated(pod, ["status", "podIP"], "10.42.0.5"),
            _mutated(pod, ["status", "containerStatuses", 0, "containerID"], ""),
            _mutated(pod, ["status", "containerStatuses", 0, "containerID"], "abc"),
            _mutated(pod, ["status", "containerStatuses", 0, "ready"], False),
            _mutated(pod, ["status", "containerStatuses", 0, "started"], _DELETE),
            _mutated(pod, ["status", "containerStatuses", 0, "state"], {"waiting": {}}),
            _mutated(pod, ["status", "containerStatuses"], []),
            _mutated(pod, ["status", "qosClass"], ""),
            _mutated(pod, ["status", "startTime"], _DELETE),
        ],
        "events": [
            {"items": events["items"][1:]},
            _mutated(events, ["items", 0, "involvedObject", "name"], "other"),
            _mutated(events, ["items", 0, "reason"], "FailedMount"),
        ],
        "unscheduled": [
            # A bare Pod (scheduler busy / stopped): never evidence.
            ({"metadata": {"uid": "u-q"}}, {}),
            (_mutated(pending, ["status", "conditions"], []), {}),
            (_mutated(pending, ["status"], {"phase": "Pending"}), {}),
            (_mutated(pending, ["spec", "nodeName"], "n1"), {}),
            (_mutated(pending, ["status", "phase"], "Running"), {}),
            (_mutated(pending, ["status", "conditions", 0, "status"], "True"), {}),
            (_mutated(pending, ["status", "conditions", 0, "reason"], "SchedulerError"), {}),
            (_mutated(pending, ["status", "conditions", 0, "message"], "0/2 nodes are available: 2 node(s) didn't match Pod's node affinity/selector."), {}),
            # Upstream names the taints: another node's taint is not ours.
            (_mutated(pending, ["status", "conditions", 0, "message"], "0/1 nodes are available: 1 node(s) had untolerated taint {node-role.kubernetes.io/control-plane: }."), {}),
            # Aggregated (RustKube) message: two tainted nodes is ambiguous.
            (_mutated(pending, ["status", "conditions", 0, "message"], "0/2 nodes are available: 2 node(s) had untolerated taint(s)."), {}),
            (_mutated(pending, ["status", "conditions", 0, "message"], "0/12 nodes are available: 11 node(s) had untolerated taint(s)."), {}),
            # Events must be FailedScheduling, for THIS Pod UID, naming the taint.
            (_mutated(pending, ["status", "conditions"], []), {"items": [{"reason": "FailedScheduling", "involvedObject": {"kind": "Pod", "uid": "other"}, "message": upstream_msg}]}),
            (_mutated(pending, ["status", "conditions"], []), {"items": [{"reason": "Scheduled", "involvedObject": {"kind": "Pod", "uid": "u-q"}, "message": upstream_msg}]}),
            (_mutated(pending, ["status", "conditions"], []), {"items": [{"reason": "FailedScheduling", "involvedObject": {"kind": "Pod", "uid": "u-q"}, "message": "0/1 nodes are available."}]}),
        ],
        "runtime-kill": [
            (rt_before, rt_before),  # rt never killed / respawned
            (rt_before, {**rt_after, "init_pid": 4243}),  # container re-created
            (rt_before, {**rt_after, "init_starttime": 778}),  # PID reused by a new process
            (rt_before, {**rt_after, "container_id": "rustkube://abc-1"}),
            (rt_before, {**rt_after, "restart_count": 1}),
            (rt_before, {**rt_after, "pod_uid": "u-new"}),
            (rt_before, {**rt_after, "anchor_pid": 300}),  # whole runtime replaced
            (rt_before, {**rt_after, "init_pid": 0}),
            ({**rt_before, "container_id": "abc"}, {**rt_after, "container_id": "abc"}),
            ({k: v for k, v in rt_before.items() if k != "restart_count"}, rt_after),
        ],
    }
    # Positive variants: FailedScheduling event only; RustKube's aggregated message.
    bare = _mutated(pending, ["status", "conditions"], [])
    check_taint_rejection(bare, {"items": [{"reason": "FailedScheduling", "involvedObject": {"kind": "Pod", "uid": "u-q"}, "message": upstream_msg}]}, INTEROP_TAINT_KEY)
    rk_msg = "0/2 nodes are available: 1 node(s) had untolerated taint(s), 1 node(s) didn't match Pod's node affinity/selector."
    check_taint_rejection(_mutated(pending, ["status", "conditions", 0, "message"], rk_msg), {}, INTEROP_TAINT_KEY)
    # IPv6 status addresses compare by value, not text.
    v6 = _mutated(_mutated(pod, ["status", "hostIP"], "fd00:0::7"), ["status", "hostIPs"], [{"ip": "fd00::7"}])
    v6 = _mutated(_mutated(v6, ["status", "podIP"], "fd00::7"), ["status", "podIPs"], [{"ip": "fd00::7"}])
    check_pod_ready(v6, "n1", "fd00::0007", uid="u-pod")
    for name, cases in bad_cases.items():
        expect(cases, f"validator {name} has no negative fixture")
        for i, case in enumerate(cases):
            try:
                validators[name](case)
            except CheckFailed:
                continue
            raise CheckFailed(f"validator {name} accepted bad fixture #{i}")


def _self_test_report() -> None:
    def build(stages: list[tuple[str, bool, str]]) -> Report:
        r = Report("self-test", "n1")
        for name, required, status in stages:
            r.stages.append({"name": name, "required": required, "status": status, "detail": ""})
        return r

    cases = [
        ([], 1),
        ([("a", True, "pass")], 0),
        ([("a", True, "pass"), ("b", False, "skip")], 0),
        ([("a", True, "pass"), ("b", True, "skip")], 1),
        ([("a", True, "pass"), ("b", False, "fail")], 1),
        ([("a", True, "pass"), ("b", True, "fail")], 1),
        ([("a", False, "pass")], 1),
    ]
    with PrivateWorkdir() as wd:
        for i, (stages, want) in enumerate(cases):
            path = wd.file(f"report-{i}.json")
            with open(os.devnull, "w") as dn, contextlib.redirect_stdout(dn), contextlib.redirect_stderr(dn):
                rc = finish(build(stages), str(path))
            doc = json.loads(path.read_text(encoding="utf-8"))
            expect(rc == want, f"report case {i}: exit {rc}, want {want}")
            expect(doc["ok"] == (rc == 0) and doc["exit_code"] == rc, f"report case {i}: document disagrees with exit code")
            expect(doc["failed"] == sum(s[2] == "fail" for s in stages), f"report case {i}: failed count")
        # Blocked stages are recorded as skipped (and fail a required gate).
        r = Report("self-test", "n1")
        with open(os.devnull, "w") as dn, contextlib.redirect_stdout(dn):
            r.run("first", lambda: (_ for _ in ()).throw(CheckFailed("boom")))
            r.run("second", lambda: "ok", needs=("first",))
        expect([s["status"] for s in r.stages] == ["fail", "skip"], f"needs: {r.stages}")
        expect(not r.ok(), "a failed gate reported ok")
        # Milestone qualification: only a passing gate-owned run with the
        # runtime-SIGKILL stage passed, against an isolated K3s
        # (`--target kubeconfig`, `+k3s` gitVersion), counts; fake / external
        # never do, and a local RustKube server never does.
        kill_skipped = (RUNTIME_KILL_STAGE, False, "skip")
        kill_passed = (RUNTIME_KILL_STAGE, True, "pass")
        kill_failed = (RUNTIME_KILL_STAGE, True, "fail")
        k3s, k3s_v = "kubeconfig", "v1.31.4+k3s1"
        # (target, server_version, runtime, stages, rc, counts, verdict, mode, survival)
        qual = [
            (k3s, k3s_v, "fake", [("a", True, "pass"), kill_skipped], 0, False, "not-qualifying", "fake-smoke", "skip"),
            (k3s, k3s_v, "fake", [("a", True, "pass"), kill_passed], 0, False, "not-qualifying", "fake-smoke", "pass"),
            (k3s, k3s_v, "external", [("a", True, "pass"), kill_skipped], 0, False, "not-qualifying", "external-runtime", "skip"),
            (k3s, k3s_v, "gate-owned", [("a", True, "pass"), kill_passed], 0, True, "pass", "gate-owned-runtime", "pass"),
            (k3s, k3s_v, "gate-owned", [("a", True, "pass")], 0, False, "not-qualifying", "gate-owned-runtime", "not-run"),
            (k3s, k3s_v, "gate-owned", [("a", True, "pass"), kill_failed], 1, False, "fail", "gate-owned-runtime", "fail"),
            (k3s, k3s_v, "gate-owned", [("a", True, "fail"), kill_passed], 1, False, "fail", "gate-owned-runtime", "pass"),
            # The local RustKube server: survival visible, never the milestone.
            ("local", "v1.33.0-rustkube", "gate-owned", [("a", True, "pass"), kill_passed], 0, False,
             "not-qualifying-local-target", LOCAL_GATE_OWNED_MODE, "pass"),
            ("local", k3s_v, "gate-owned", [("a", True, "pass"), kill_passed], 0, False,
             "not-qualifying-local-target", LOCAL_GATE_OWNED_MODE, "pass"),
            ("local", None, "gate-owned", [("a", True, "pass"), kill_failed], 1, False, "fail", LOCAL_GATE_OWNED_MODE, "fail"),
            ("local", None, "fake", [("a", True, "pass"), kill_skipped], 0, False, "not-qualifying", "fake-smoke", "skip"),
            # A kubeconfig target that is not K3s (or whose version is unknown).
            (k3s, "v1.33.0-rustkube", "gate-owned", [("a", True, "pass"), kill_passed], 0, False,
             "not-qualifying-non-k3s-target", "gate-owned-runtime", "pass"),
            (k3s, None, "gate-owned", [("a", True, "pass"), kill_passed], 0, False,
             "not-qualifying-non-k3s-target", "gate-owned-runtime", "pass"),
            (k3s, "v1.31.4+k3s1-evil", "gate-owned", [("a", True, "pass"), kill_passed], 0, False,
             "not-qualifying-non-k3s-target", "gate-owned-runtime", "pass"),
        ]
        for i, (target, version, runtime, stages, want_rc, counts, verdict, mode, survival) in enumerate(qual):
            r = Report(target, "n1", runtime, server_version=version)
            for name, required, status in stages:
                r.stages.append({"name": name, "required": required, "status": status, "detail": ""})
            path = wd.file(f"qual-{i}.json")
            with open(os.devnull, "w") as dn, contextlib.redirect_stdout(dn), contextlib.redirect_stderr(dn):
                rc = finish(r, str(path))
            doc = json.loads(path.read_text(encoding="utf-8"))
            expect(rc == want_rc, f"qualification case {i}: exit {rc}, want {want_rc}")
            expect(doc["counts_for_gate"] is counts, f"qualification case {i}: counts_for_gate {doc['counts_for_gate']}")
            expect(doc["milestone_verdict"] == verdict and doc["mode"] == mode, f"qualification case {i}: {doc['milestone_verdict']} {doc['mode']}")
            expect(doc["runtime_survival_verdict"] == survival, f"qualification case {i}: survival {doc['runtime_survival_verdict']}")
            expect(doc["target"] == target and doc["server_version"] == version, f"qualification case {i}: target fields")
        # Regression (Astra R2 P1, rule 4): `--target local --runtime
        # gate-owned` with a passing SIGKILL survival never earns the K3s
        # milestone; `--target kubeconfig` against K3s with the same stages does.
        stages = [("agent-start", True, "pass"), kill_passed]
        for target, version, want in (("local", "v1.33.0-rustkube", False), ("kubeconfig", "v1.31.4+k3s1", True)):
            r = Report(target, "n1", "gate-owned", server_version=version)
            for name, required, status in stages:
                r.stages.append({"name": name, "required": required, "status": status, "detail": ""})
            doc = r.document(0)
            expect(doc["counts_for_gate"] is want, f"{target}: counts_for_gate {doc['counts_for_gate']}")
            expect((doc["milestone_verdict"] == "pass") is want, f"{target}: milestone_verdict {doc['milestone_verdict']}")
            expect(doc["runtime_survival_verdict"] == "pass", f"{target}: survival result hidden")
        # finish() refuses a forged document counting a local target.
        forged = Report("local", "n1", "gate-owned", server_version="v1.31.4+k3s1")
        forged.stages.extend([{"name": n, "required": rq, "status": st, "detail": ""} for n, rq, st in stages])
        forged.counts_for_gate = lambda: True  # type: ignore[method-assign]
        try:
            with open(os.devnull, "w") as dn, contextlib.redirect_stdout(dn), contextlib.redirect_stderr(dn):
                finish(forged, str(wd.file("forged.json")))
            raise RuntimeError("finish() accepted a report counting a local target")
        except CheckFailed as e:
            expect("local" in str(e) or "non-qualifying" in str(e), f"forged report rejected for the wrong reason: {e}")
    for v, want in (("v1.31.4+k3s1", True), ("v1.30.0-rc.1+k3s2", True), ("v1.31.4", False), ("v1.31.4+rke2r1", False), ("", False), (None, False)):
        expect(is_k3s_version(v) is want, f"is_k3s_version({v!r})")


def _self_test_guard_and_manifests() -> None:
    expect(check_target("https://127.0.0.1:6443", None, spawned_locally=True) == "127.0.0.1", "loopback")
    for url, ack in (
        ("https://10.1.2.3:6443", None),
        ("https://10.1.2.3:6443", "10.1.2.4"),
        ("https://k3s.example:6443", None),
        ("https://127.0.0.1:6443", None),
        ("http://127.0.0.1:6443", "127.0.0.1"),
    ):
        try:
            check_target(url, ack, spawned_locally=False)
        except CheckFailed:
            continue
        raise CheckFailed(f"guard accepted {url} (ack {ack})")
    expect(check_target("https://10.1.2.3:6443", "10.1.2.3", spawned_locally=False) == "10.1.2.3", "ack'd host")
    expect(check_target("https://[::1]:6443", "::1", spawned_locally=False) == "::1", "ipv6 ack")
    try:
        check_target("https://10.1.2.3:6443", None, spawned_locally=True)
        raise CheckFailed("spawned server off loopback accepted")
    except CheckFailed as e:
        expect("loopback" in str(e), str(e))
    # Synthetic paths only: the self-test never touches the real corpus/backups.
    for bad in ("/nonexistent-rk-gate/rk-corpus/x/kubeconfig", "/nonexistent-rk-gate/Backups/k3s/k3s.yaml"):
        try:
            check_kubeconfig_path(bad)
        except CheckFailed as e:
            expect("off limits" in str(e), f"guard rejected {bad} for the wrong reason: {e}")
            continue
        raise CheckFailed(f"kubeconfig guard accepted {bad}")
    kc = render_node_kubeconfig("https://127.0.0.1:6443", b"CA", "n1", b"CERT", b"KEY")
    expect("\t" not in kc and 'current-context: "n1"' in kc and "tls-server-name" not in kc, "kubeconfig shape")
    # The verified tls-server-name survives into the node kubeconfig; an
    # IPv6 server URL stays a quoted string.
    kc6 = render_node_kubeconfig("https://[fd00::1]:6443", b"CA", "n1", b"CERT", b"KEY", "k3s.internal")
    expect('    tls-server-name: "k3s.internal"\n' in kc6, f"tls-server-name dropped: {kc6}")
    expect('    server: "https://[fd00::1]:6443"\n' in kc6, "ipv6 server not quoted")
    for field, raw in (("certificate-authority-data", b"CA"), ("client-certificate-data", b"CERT"), ("client-key-data", b"KEY")):
        m = re.search(rf"{field}: (\S+)", kc)
        expect(m is not None and base64.b64decode(m.group(1)) == raw, f"kubeconfig {field}")
    csr = csr_manifest("c", b"PEM")
    expect(csr["spec"]["signerName"] == KUBELET_SIGNER and "client auth" in csr["spec"]["usages"], "csr manifest")
    pod = pod_manifest("p", "ns", "n1", DEFAULT_IMAGE, tolerate=True, command=None)
    expect(pod["spec"]["hostNetwork"] is True and pod["spec"]["tolerations"][0]["key"] == INTEROP_TAINT_KEY, "pod manifest")
    expect("tolerations" not in pod_manifest("p", "ns", "n1", DEFAULT_IMAGE, tolerate=False, command=None)["spec"], "intolerant pod")
    argv = agent_argv(Path("/bin/rustkube"), Path("/w/node.kubeconfig"), "n1", "10.0.0.7", Path("/w/agent"), node_labels("r1"), ["--fake-runtime"])
    expect(argv[1] == "agent" and "--kubeconfig" in argv and "--fake-runtime" in argv, f"agent argv {argv}")
    labels_flag = argv[argv.index("--node-labels") + 1].split(",")
    expect(f"{RUN_LABEL_KEY}=r1" in labels_flag and "rustkube.io/interop=k3s" in labels_flag, f"agent labels {labels_flag}")
    expect(f"{INTEROP_TAINT_KEY}={INTEROP_TAINT_VALUE}:{INTEROP_TAINT_EFFECT}" in argv, "agent taint flag")
    expect("--bootstrap-token" not in argv and "--bootstrap-kubeconfig" not in argv, "agent must not bootstrap")


_FAKE_KUBECTL = """
import json, os, sys
with open(os.environ["RK_FAKE_KUBECTL_LOG"], "a", encoding="utf-8") as f:
    f.write(json.dumps({"argv": sys.argv[1:], "KUBECONFIG": os.environ.get("KUBECONFIG"), "KUBERC": os.environ.get("KUBERC"), "HOME": os.environ.get("HOME")}) + "\\n")
args = [a for a in sys.argv[1:] if not a.startswith(("--kubeconfig=", "--request-timeout="))]
if args[:2] == ["config", "view"]:
    sys.stdout.write(os.environ["RK_FAKE_KUBECTL_VIEW"])
    sys.exit(0)
sys.stderr.write("network request")
sys.exit(97)
"""

_DUMMY_CA = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"


def _view(server: str = "https://10.1.2.3:6443", cluster: dict | None = None, user: dict | None = None) -> dict:
    c = {"server": server, "certificate-authority-data": b64(_DUMMY_CA)} if cluster is None else {"server": server, **cluster}
    return {
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": "ctx",
        "clusters": [{"name": "c", "cluster": c}],
        "users": [{"name": "u", "user": {"token": "secret-admin-token"} if user is None else user}],
        "contexts": [{"name": "ctx", "context": {"cluster": "c", "user": "u"}}],
    }


@contextlib.contextmanager
def _env(**kv: str | None):
    old = {k: os.environ.get(k) for k in kv}
    try:
        for k, v in kv.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _self_test_kubeconfig_pinning(wd: PrivateWorkdir) -> None:
    # Pure: relative certificate-authority resolves against the SOURCE file's
    # directory, never the harness cwd.
    src_dir = wd.file("src")
    os.mkdir(src_dir)
    (src_dir / "ca.crt").write_bytes(_DUMMY_CA)
    source = src_dir / "admin.kubeconfig"
    source.write_text("{}", encoding="utf-8")
    cwd = os.getcwd()
    os.chdir("/")
    try:
        expect(resolve_kubeconfig_path("ca.crt", source) == str(src_dir / "ca.crt"), "relative CA path not resolved against the kubeconfig")
        t = validate_kubeconfig_snapshot(
            _view(cluster={"certificate-authority": "ca.crt", "tls-server-name": "k3s.internal"}), source, "10.1.2.3", spawned_locally=False
        )
    finally:
        os.chdir(cwd)
    expect(t["ca_pem"] == _DUMMY_CA and t["tls_server_name"] == "k3s.internal" and t["host"] == "10.1.2.3", f"snapshot target {t}")
    bad_views = {
        "insecure-skip-tls-verify": _view(cluster={"certificate-authority-data": b64(_DUMMY_CA), "insecure-skip-tls-verify": True}),
        "insecure, no CA": _view(cluster={"insecure-skip-tls-verify": True}),
        "no CA": _view(cluster={}),
        "empty CA data": _view(cluster={"certificate-authority-data": ""}),
        "non-PEM CA": _view(cluster={"certificate-authority-data": b64(b"junk")}),
        "missing CA file": _view(cluster={"certificate-authority": "nope.crt"}),
        "corpus CA file": _view(cluster={"certificate-authority": "/nonexistent-rk-gate/rk-corpus/ca.crt"}),
        "backup client cert": _view(user={"client-certificate": "/nonexistent-rk-gate/Backups/k3s/c.crt", "client-key": "k"}),
        "exec plugin": _view(user={"exec": {"command": "kubectl-oidc", "args": ["--key=innocent.key"]}}),
        "auth-provider": _view(user={"auth-provider": {"name": "oidc", "config": {"idp-certificate-authority": "ca.crt"}}}),
        "CA path + data": _view(cluster={"certificate-authority": "ca.crt", "certificate-authority-data": b64(_DUMMY_CA)}),
        "unacked host": _view(server="https://10.9.9.9:6443"),
        "http": _view(server="http://10.1.2.3:6443"),
        "two contexts": {**_view(), "contexts": _view()["contexts"] * 2},
        "context mismatch": {**_view(), "current-context": "other"},
    }
    for what, view in bad_views.items():
        try:
            validate_kubeconfig_snapshot(view, source, "10.1.2.3", spawned_locally=False)
        except CheckFailed:
            continue
        raise CheckFailed(f"snapshot validator accepted {what}")

    # No network request before validation: a fake kubectl records every
    # invocation; a rejected snapshot (insecure-skip-tls-verify + an admin
    # token) must stop after the OFFLINE `config view`.
    if os.statvfs(wd.path).f_flag & getattr(os, "ST_NOEXEC", 0):
        log(f"self-test: {wd.path} is mounted noexec, skipping the fake-kubectl pinning check (set TMPDIR)")
        return
    fake = wd.file("fake-kubectl")
    fake.write_text(f"#!{sys.executable}\n{_FAKE_KUBECTL}", encoding="utf-8")
    os.chmod(fake, 0o700)
    calls = wd.file("fake-kubectl.log")

    def invocations() -> list[dict]:
        if not calls.is_file():
            return []
        return [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]

    ambient = {"KUBECONFIG": "/nonexistent-rk-gate/ambient", "KUBERC": "/nonexistent-rk-gate/kuberc", "RK_FAKE_KUBECTL_LOG": str(calls)}
    for i, view in enumerate([bad_views["insecure-skip-tls-verify"], bad_views["unacked host"], bad_views["no CA"]]):
        with PrivateWorkdir() as pw, _env(RK_FAKE_KUBECTL_VIEW=json.dumps(view), **ambient):
            try:
                pin_target(str(fake), source, pw, "10.1.2.3", spawned_locally=False)
                raise RuntimeError(f"pin_target accepted bad snapshot #{i}")
            except CheckFailed:
                pass
            expect(not os.path.lexists(pw.path / "target.kubeconfig"), "a rejected snapshot was written")
    seen = invocations()
    expect(len(seen) == 3, f"fake kubectl calls {seen}")
    for c in seen:
        expect(c["argv"][1:3] == ["config", "view"] and "--flatten" not in c["argv"] and "--minify" in c["argv"], f"pre-validation call {c['argv']}")
        expect(c["KUBECONFIG"] is None and c["KUBERC"] is None, f"ambient kubeconfig leaked: {c}")

    # Regression (Astra R2 P1, rule 2): a context whose credentials live under
    # Backups/k3s/ or rk-corpus/ is refused from the UNflattened view, BEFORE
    # any flatten or read -- `--flatten` would have inlined the key bytes and
    # erased the path the off-limits check needs. Synthetic locations inside
    # the private workdir only (never the real backups / corpus).
    secret = b"RK-GATE-SYNTHETIC-OFF-LIMITS-KEY"
    backup_dir = wd.file("Backups")
    os.makedirs(backup_dir / "k3s", mode=0o700)
    (backup_dir / "k3s" / "client.key").write_bytes(secret)
    os.makedirs(wd.file("rk-corpus"), mode=0o700)
    (wd.file("rk-corpus") / "token").write_bytes(secret)
    os.symlink(backup_dir / "k3s" / "client.key", src_dir / "innocent.key")
    (src_dir / "client.crt").write_bytes(_DUMMY_CA)
    off_limits_views = {
        "absolute Backups/k3s client-key": _view(user={"client-certificate": "client.crt", "client-key": str(backup_dir / "k3s" / "client.key")}),
        "relative Backups/k3s client-key": _view(user={"client-certificate": "client.crt", "client-key": "../Backups/k3s/client.key"}),
        "symlink into Backups/k3s": _view(user={"client-certificate": "client.crt", "client-key": "innocent.key"}),
        "rk-corpus tokenFile": _view(user={"tokenFile": "../rk-corpus/token"}),
        "Backups/k3s CA": _view(cluster={"certificate-authority": "../Backups/k3s/client.key"}),
    }
    for what, view in off_limits_views.items():
        try:
            check_kubeconfig_refs(view, source)
            raise RuntimeError(f"check_kubeconfig_refs accepted {what}")
        except CheckFailed as e:
            expect("off limits" in str(e) and "before any read" in str(e), f"{what} refused for the wrong reason: {e}")
        try:
            inline_kubeconfig_files(view, source)
            raise RuntimeError(f"inline_kubeconfig_files read {what}")
        except CheckFailed as e:
            expect("off limits" in str(e), f"{what} inlined: {e}")
    calls.unlink()
    for i, (what, view) in enumerate(off_limits_views.items()):
        with PrivateWorkdir() as pw, _env(RK_FAKE_KUBECTL_VIEW=json.dumps(view), **ambient):
            try:
                pin_target(str(fake), source, pw, "10.1.2.3", spawned_locally=False)
                raise RuntimeError(f"pin_target accepted {what}")
            except CheckFailed as e:
                expect("off limits" in str(e), f"{what}: {e}")
            expect(not os.path.lexists(pw.path / "target.kubeconfig"), f"{what}: a snapshot was written")
    seen = invocations()
    expect(len(seen) == len(off_limits_views), f"off-limits: fake kubectl calls {seen}")
    for c in seen:
        expect(c["argv"][1:3] == ["config", "view"] and "--flatten" not in c["argv"], f"off-limits: flatten / network call {c['argv']}")
    # The harness's own inlining of an ALLOWED relative key + token file.
    (src_dir / "client.key").write_bytes(b"KEY")
    (src_dir / "token").write_bytes(b"tok-123\n")
    flat = inline_kubeconfig_files(_view(user={"client-certificate": "client.crt", "client-key": "client.key"}), source)
    fu = flat["users"][0]["user"]
    expect(
        fu == {"client-certificate-data": b64(_DUMMY_CA), "client-key-data": b64(b"KEY")} and "certificate-authority-data" in flat["clusters"][0]["cluster"],
        f"inlined user {fu}",
    )
    expect(inline_kubeconfig_files(_view(user={"tokenFile": "token"}), source)["users"][0]["user"] == {"token": "tok-123"}, "tokenFile inline")

    # Regression (Astra R3 P1, rule 2): dynamic credential plugins (whose
    # flags -- e.g. `--key=` a symlink into Backups/k3s/ -- cannot be checked
    # statically) and ambiguous path+inline TLS pairs (client-go
    # validation.go) are refused from the UNflattened view, before any read
    # and before ANY API call.
    sym_key = str(src_dir / "innocent.key")  # -> Backups/k3s/client.key
    exec_v1 = "client.authentication.k8s.io/v1"
    refused_views = {
        "exec --key=symlink into Backups/k3s": (
            _view(user={"exec": {"apiVersion": exec_v1, "command": "kubectl-oidc", "args": [f"--key={sym_key}"]}}),
            "exec credential plugin",
        ),
        "exec relative --key=symlink": (
            _view(user={"exec": {"apiVersion": exec_v1, "command": "cat", "args": ["--key=innocent.key"], "env": [{"name": "K", "value": "innocent.key"}]}}),
            "exec credential plugin",
        ),
        "exec rk-corpus command": (_view(user={"exec": {"apiVersion": exec_v1, "command": "../rk-corpus/token"}}), "exec credential plugin"),
        "exec empty": (_view(user={"exec": {}}), "exec credential plugin"),
        "exec beside a static token": (_view(user={"token": "t", "exec": {"apiVersion": exec_v1, "command": "true"}}), "exec credential plugin"),
        "auth-provider": (
            _view(user={"auth-provider": {"name": "oidc", "config": {"client-key": f"--key={sym_key}", "idp-issuer-url": "https://idp"}}}),
            "auth-provider credential plugin",
        ),
        "auth-provider empty": (_view(user={"auth-provider": {}}), "auth-provider credential plugin"),
        "CA path + data": (
            _view(cluster={"certificate-authority": "ca.crt", "certificate-authority-data": b64(_DUMMY_CA)}),
            "both certificate-authority and certificate-authority-data",
        ),
        "client cert path + data": (
            _view(user={"client-certificate": "client.crt", "client-certificate-data": b64(_DUMMY_CA), "client-key-data": b64(b"KEY")}),
            "both client-certificate and client-certificate-data",
        ),
        "client key path + data": (
            _view(user={"client-certificate-data": b64(_DUMMY_CA), "client-key": "client.key", "client-key-data": b64(b"KEY")}),
            "both client-key and client-key-data",
        ),
    }
    for what, (view, why) in refused_views.items():
        for fn in (check_kubeconfig_refs, inline_kubeconfig_files):
            try:
                fn(view, source)
                raise RuntimeError(f"{fn.__name__} accepted {what}")
            except CheckFailed as e:
                expect(why in str(e) and "before any read" in str(e), f"{fn.__name__}: {what} refused for the wrong reason: {e}")
        try:
            validate_kubeconfig_snapshot(view, source, "10.1.2.3", spawned_locally=False)
            raise RuntimeError(f"validate_kubeconfig_snapshot accepted {what}")
        except CheckFailed as e:
            expect(why in str(e), f"validate_kubeconfig_snapshot: {what}: {e}")
    calls.unlink()
    for what, (view, why) in refused_views.items():
        with PrivateWorkdir() as pw, _env(RK_FAKE_KUBECTL_VIEW=json.dumps(view), **ambient):
            try:
                pin_target(str(fake), source, pw, "10.1.2.3", spawned_locally=False)
                raise RuntimeError(f"pin_target accepted {what}")
            except CheckFailed as e:
                expect(why in str(e), f"pin_target: {what}: {e}")
            expect(not os.path.lexists(pw.path / "target.kubeconfig"), f"{what}: a snapshot was written")
    seen = invocations()
    expect(len(seen) == len(refused_views), f"refused: fake kubectl calls {seen}")
    for c in seen:
        expect(c["argv"][1:3] == ["config", "view"] and "--flatten" not in c["argv"], f"refused: flatten / network call {c['argv']}")

    # tokenFile wins over an inline token (client-go round_trippers.go), and
    # an unreadable / empty tokenFile fails closed (never falls back to the
    # inline token).
    both = inline_kubeconfig_files(_view(user={"token": "inline-admin-token", "tokenFile": "token"}), source)["users"][0]["user"]
    expect(both == {"token": "tok-123"}, f"token + tokenFile: {both}")
    (src_dir / "empty-token").write_bytes(b" \n")
    os.mkdir(src_dir / "token-dir")
    for bad in ("missing-token", "empty-token", "token-dir"):
        view = _view(user={"token": "inline-admin-token", "tokenFile": bad})
        try:
            inline_kubeconfig_files(view, source)
            raise RuntimeError(f"unreadable tokenFile {bad} accepted")
        except CheckFailed as e:
            expect(bad in str(e), f"tokenFile {bad}: {e}")
        calls.unlink()
        with PrivateWorkdir() as pw, _env(RK_FAKE_KUBECTL_VIEW=json.dumps(view), **ambient):
            try:
                pin_target(str(fake), source, pw, "10.1.2.3", spawned_locally=False)
                raise RuntimeError(f"pin_target accepted tokenFile {bad}")
            except CheckFailed:
                pass
            expect(not os.path.lexists(pw.path / "target.kubeconfig"), f"tokenFile {bad}: a snapshot was written")
        seen = invocations()
        expect(len(seen) == 1 and seen[0]["argv"][1:3] == ["config", "view"], f"tokenFile {bad}: calls {seen}")
    calls.unlink()
    good_tf = _view(user={"token": "inline-admin-token", "tokenFile": "token"})
    with PrivateWorkdir() as pw, _env(RK_FAKE_KUBECTL_VIEW=json.dumps(good_tf), **ambient):
        snap, _target = pin_target(str(fake), source, pw, "10.1.2.3", spawned_locally=False)
        snap_user = json.loads(snap.read_text(encoding="utf-8"))["users"][0]["user"]
        expect(snap_user == {"token": "tok-123"}, f"snapshot user {snap_user}")
    # An accepted snapshot is private, exactly the validated view, and the
    # ONLY kubeconfig later calls use -- a context switch / edit of the source
    # afterwards changes nothing.
    calls.unlink()
    good = _view(cluster={"certificate-authority-data": b64(_DUMMY_CA), "tls-server-name": "k3s.internal"})
    with PrivateWorkdir() as pw, _env(RK_FAKE_KUBECTL_VIEW=json.dumps(good), **ambient):
        snap, target = pin_target(str(fake), source, pw, "10.1.2.3", spawned_locally=False)
        expect(stat.S_IMODE(os.lstat(snap).st_mode) == 0o600 and snap.parent == pw.path, f"snapshot {snap} not private")
        expect(json.loads(snap.read_text(encoding="utf-8")) == good and target["tls_server_name"] == "k3s.internal", "snapshot content")
        source.write_text(json.dumps({**good, "current-context": "homelab"}), encoding="utf-8")
        Kubectl(str(fake), snap, pw.path).run("get", "node", "x", check=False)
        last = invocations()[-1]
        expect(f"--kubeconfig={snap}" in last["argv"] and last["KUBECONFIG"] is None and last["KUBERC"] is None, f"kubectl not pinned: {last}")
        expect(last["HOME"] == str(pw.path), f"kubectl HOME {last['HOME']}")
        expect(json.loads(snap.read_text(encoding="utf-8")) == good, "snapshot changed after the source did")

    # With a real kubectl (offline: `config view` only, never --flatten):
    # --minify keeps ONLY the current context, the harness inlines a relative
    # CA path resolved against the source kubeconfig, tls-server-name is
    # preserved -- and a Backups/k3s/ client-key is refused before inlining.
    kubectl = shutil.which("kubectl")
    if not kubectl:
        log("self-test: kubectl not on PATH, skipping the real `config view --flatten` check")
        return
    two = {
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": "test-vm",
        "clusters": [
            {"name": "vm", "cluster": {"server": "https://10.1.2.3:6443", "certificate-authority": "ca.crt", "tls-server-name": "k3s.internal"}},
            {"name": "home", "cluster": {"server": "https://10.0.0.1:6443", "insecure-skip-tls-verify": True}},
        ],
        "users": [{"name": "a", "user": {"token": "t"}}, {"name": "b", "user": {"token": "h"}}],
        "contexts": [{"name": "test-vm", "context": {"cluster": "vm", "user": "a"}}, {"name": "homelab", "context": {"cluster": "home", "user": "b"}}],
    }
    source.write_text(json.dumps(two), encoding="utf-8")
    os.chdir("/")
    try:
        with PrivateWorkdir() as pw, _env(**ambient):
            snap, target = pin_target(kubectl, source, pw, "10.1.2.3", spawned_locally=False)
            view = json.loads(snap.read_text(encoding="utf-8"))
    finally:
        os.chdir(cwd)
    expect([c["name"] for c in view.get("contexts") or []] == ["test-vm"], f"minify kept {view.get('contexts')}")
    expect(target["ca_pem"] == _DUMMY_CA and target["tls_server_name"] == "k3s.internal", f"flattened target {target}")
    expect("certificate-authority" not in view["clusters"][0]["cluster"], f"CA path left in the snapshot: {view['clusters'][0]}")
    two["users"][0]["user"] = {"client-certificate": "client.crt", "client-key": "../Backups/k3s/client.key"}
    source.write_text(json.dumps(two), encoding="utf-8")
    os.chdir("/")
    try:
        with PrivateWorkdir() as pw, _env(**ambient):
            try:
                pin_target(kubectl, source, pw, "10.1.2.3", spawned_locally=False)
                raise RuntimeError("real kubectl: Backups/k3s client-key accepted")
            except CheckFailed as e:
                expect("off limits" in str(e) and "client-key" in str(e), f"real kubectl: wrong refusal {e}")
            expect(not os.path.lexists(pw.path / "target.kubeconfig"), "real kubectl: snapshot written")
    finally:
        os.chdir(cwd)


class _FakeNodes:
    """A kubectl stand-in holding one Node. `create` behaves like the API
    server: AlreadyExists (409) when a Node of that name is present."""

    def __init__(self, node: dict | None, *, create_uid: str = "u-created") -> None:
        self.node = node
        self.create_uid = create_uid
        self.calls: list[tuple] = []

    def get(self, *args: str) -> dict | None:
        self.calls.append(("get", *args))
        return self.node

    def run(self, *args: str, stdin: str | None = None, **_kw: object) -> subprocess.CompletedProcess:
        self.calls.append(args)
        if args[:1] == ("create",):
            obj = json.loads(stdin or "{}")
            name = _meta(obj).get("name")
            if self.node is not None:
                return subprocess.CompletedProcess(
                    args, 1, "", f'Error from server (AlreadyExists): error when creating "STDIN": nodes "{name}" already exists\n'
                )
            obj["metadata"]["uid"] = self.create_uid
            self.node = obj
            return subprocess.CompletedProcess(args, 0, json.dumps(obj), "")
        return subprocess.CompletedProcess(args, 0, "", "")

    def mutations(self) -> list[tuple]:
        return [c for c in self.calls if c[0] in ("delete", "patch", "cordon", "create")]


def _self_test_node_ownership(wd: PrivateWorkdir) -> None:
    a, b = secrets.token_hex(4), secrets.token_hex(4)
    expect(default_node_name(a) != default_node_name(b), "default node names collide")
    for n in (default_node_name(a), default_node_name(b)):
        expect(NODE_NAME_RE.match(n) is not None and n.startswith(NODE_PREFIX), f"bad default node name {n}")
    ours = {"metadata": {"name": "n1", "uid": "u-1", "labels": {RUN_LABEL_KEY: "r1"}}}
    expect(owned_node_uid(ours, "n1", "r1") == "u-1", "own node not recognised")
    for node, name, run in (
        (ours, "n1", "r2"),
        (ours, "n2", "r1"),
        (ours, "n1", ""),
        ({"metadata": {"name": "n1", "uid": "u-1"}}, "n1", "r1"),
        (_mutated(ours, ["metadata", "uid"], ""), "n1", "r1"),
        (None, "n1", "r1"),
    ):
        expect(owned_node_uid(node, name, run) is None, f"foreign node treated as ours: {node} {name} {run}")
    # Deletion: only ours, only with our recorded UID, only with a UID precondition.
    for node, uid in (
        (_mutated(ours, ["metadata", "labels", RUN_LABEL_KEY], "r2"), "u-1"),  # another run's node
        (_mutated(ours, ["metadata", "labels"], {}), "u-1"),  # unlabelled (adopted / foreign)
        (_mutated(ours, ["metadata", "uid"], "u-2"), "u-1"),  # replaced meanwhile
    ):
        k = _FakeNodes(node)
        try:
            delete_owned_node(k, wd, "n1", "r1", uid)
            raise RuntimeError(f"deleted a foreign node {node}")
        except CheckFailed:
            pass
        expect(all(c[0] == "get" for c in k.calls), f"foreign node delete issued: {k.calls}")
    k = _FakeNodes(None)
    expect(delete_owned_node(k, wd, "n1", "r1", "u-1") == "already gone" and all(c[0] == "get" for c in k.calls), "gone node")
    k = _FakeNodes(ours)
    delete_owned_node(k, wd, "n1", "r1", "u-1")
    deletes = [c for c in k.calls if c[0] == "delete"]
    expect(len(deletes) == 1 and deletes[0][1:3] == ("--raw", "/api/v1/nodes/n1") and deletes[0][3] == "-f", f"delete call {deletes}")
    body = json.loads(Path(deletes[0][4]).read_text(encoding="utf-8"))
    expect(body.get("kind") == "DeleteOptions" and body.get("preconditions") == {"uid": "u-1"}, f"delete body {body}")
    try:
        node_delete_options("")
        raise RuntimeError("unconditional delete options accepted")
    except CheckFailed:
        pass

    # Regression (Astra R2 P1, rule 1): the HARNESS creates the Node and
    # records only the UID of that create response.
    taint = (INTEROP_TAINT_KEY, INTEROP_TAINT_VALUE, INTEROP_TAINT_EFFECT)
    m = node_manifest("n1", "r1", taint)
    expect(m["metadata"]["labels"].get(RUN_LABEL_KEY) == "r1" and m["metadata"]["labels"].get("kubernetes.io/hostname") == "n1", f"node manifest {m}")
    expect(m["spec"]["taints"] == [{"key": INTEROP_TAINT_KEY, "value": INTEROP_TAINT_VALUE, "effect": INTEROP_TAINT_EFFECT}], "node manifest taint")
    expect("uid" not in m["metadata"] and "resourceVersion" not in m["metadata"], "node manifest must be a plain create")
    k = _FakeNodes(None, create_uid="u-ours")
    expect(create_owned_node(k, "n1", "r1", taint) == "u-ours", "creation uid not taken from the create response")
    creates = [c for c in k.calls if c[0] == "create"]
    expect(creates == [("create", "-f", "-", "-o", "json")], f"create must be a plain, non-force create: {creates}")
    # Later, the Node is replaced by another process with OUR run label
    # (a kubelet adopted it and re-asserted --node-labels): never touched.
    k.node = _mutated(k.node, ["metadata", "uid"], "u-foreign")
    k.calls.clear()
    try:
        cleanup_owned_node(k, wd, "n1", "r1", "u-ours")
        raise RuntimeError("cleanup deleted a replaced node")
    except CheckFailed:
        pass
    expect(not k.mutations(), f"replaced node mutated: {k.mutations()}")
    # A Node created by another process BEFORE ours (or concurrently): the
    # create fails closed, nothing is recorded, cleanup deletes NOTHING --
    # even though that Node carries our run label.
    foreign = {"kind": "Node", "metadata": {"name": "n1", "uid": "u-foreign", "labels": {RUN_LABEL_KEY: "r1", "kubernetes.io/hostname": "n1"}}}
    k = _FakeNodes(foreign)
    state: dict[str, str] = {}
    try:
        state["node_uid"] = create_owned_node(k, "n1", "r1", taint)
        raise RuntimeError("create_owned_node adopted an existing node")
    except CheckFailed as e:
        expect("already exists" in str(e), f"wrong refusal: {e}")
    expect("node_uid" not in state, "a foreign UID was recorded")
    k.calls.clear()
    msg = cleanup_owned_node(k, wd, "n1", "r1", state.get("node_uid"))
    expect("NOT deleting" in msg and not k.calls, f"cleanup touched a node it never created: {msg} {k.calls}")
    expect(k.node == foreign, "foreign node changed")
    # A create response that is not our Node is refused too.
    for bad in ({"kind": "Node", "metadata": {"name": "n1", "uid": "u-1"}}, {"kind": "Status"}, None):
        class _Odd(_FakeNodes):
            def run(self, *args: str, **kw: object) -> subprocess.CompletedProcess:
                self.calls.append(args)
                return subprocess.CompletedProcess(args, 0, "" if bad is None else json.dumps(bad), "")

        try:
            create_owned_node(_Odd(None), "n1", "r1", taint)
            raise RuntimeError(f"create_owned_node accepted response {bad}")
        except CheckFailed:
            pass
    # Positive: our own Node, still carrying our UID + label, is cordoned with
    # uid/label `test` ops and deleted with a UID precondition.
    k = _FakeNodes(None, create_uid="u-ours")
    uid = create_owned_node(k, "n1", "r1", taint)
    cordon_owned_node(k, "n1", "r1", uid)
    patch_call = [c for c in k.calls if c[0] == "patch"]
    expect(len(patch_call) == 1 and patch_call[0][1:4] == ("node", "n1", "--type=json"), f"cordon call {patch_call}")
    ops = json.loads(patch_call[0][patch_call[0].index("-p") + 1])
    expect(
        ops[0] == {"op": "test", "path": "/metadata/uid", "value": "u-ours"}
        and ops[1] == {"op": "test", "path": "/metadata/labels/rustkube.io~1first-pod-run", "value": "r1"}
        and ops[2] == {"op": "add", "path": "/spec/unschedulable", "value": True},
        f"cordon patch {ops}",
    )
    expect("deleted node n1 uid=u-ours" in cleanup_owned_node(k, wd, "n1", "r1", uid), "own node not deleted")
    for bad_uid, bad_run in (("", "r1"), ("u-ours", "")):
        try:
            cordon_owned_node(k, "n1", bad_run, bad_uid)
            raise RuntimeError("unguarded cordon accepted")
        except CheckFailed:
            pass


class _FakeSock:
    def __init__(self, family: int, kind: int) -> None:
        self.family, self.kind, self.addr = family, kind, None

    def __enter__(self) -> "_FakeSock":
        return self

    def __exit__(self, *exc: object) -> bool:
        return False

    def connect(self, addr: tuple) -> None:
        self.addr = addr

    def getsockname(self) -> tuple:
        return ("fd00::7%eth0", 40000, 0, 2) if self.family == socket.AF_INET6 else ("10.0.0.7", 40000)


def _self_test_route_ip() -> None:
    made: list[_FakeSock] = []

    def factory(family: int, kind: int) -> _FakeSock:
        s = _FakeSock(family, kind)
        made.append(s)
        return s

    def no_resolve(*_a: object) -> list:
        raise CheckFailed("a literal must not be resolved")

    for host, want in (("::1", "::1"), ("[::1]", "::1"), ("127.0.0.1", "127.0.0.1"), ("127.0.0.2", "127.0.0.1"), ("localhost", "127.0.0.1")):
        got = route_ip(host, 6443, sock_factory=factory, resolve=no_resolve)
        expect(got == want, f"route_ip({host}) = {got}, want {want}")
    expect(not made, "loopback endpoints must not probe")
    expect(route_ip("2001:db8::10", 6443, sock_factory=factory, resolve=no_resolve) == "fd00::7", "ipv6 literal")
    expect(made[-1].family == socket.AF_INET6 and made[-1].kind == socket.SOCK_DGRAM, "ipv6 literal probed with the wrong family")
    expect(made[-1].addr is not None and made[-1].addr[:2] == ("2001:db8::10", 6443), f"ipv6 probe target {made[-1].addr}")
    expect(route_ip("[2001:db8::10]", 6443, sock_factory=factory, resolve=no_resolve) == "fd00::7", "bracketed ipv6 literal")
    expect(route_ip("10.1.2.3", 6443, sock_factory=factory, resolve=no_resolve) == "10.0.0.7", "ipv4 literal")
    expect(made[-1].family == socket.AF_INET, "ipv4 literal probed with the wrong family")
    v6_name = lambda *_a: [(socket.AF_INET6, socket.SOCK_DGRAM, 0, "", ("2001:db8::10", 6443, 0, 0))]  # noqa: E731
    expect(route_ip("k3s.test", 6443, sock_factory=factory, resolve=v6_name) == "fd00::7" and made[-1].family == socket.AF_INET6, "ipv6 name")
    v6_lo = lambda *_a: [(socket.AF_INET6, socket.SOCK_DGRAM, 0, "", ("::1", 6443, 0, 0))]  # noqa: E731
    n = len(made)
    expect(route_ip("k3s.test", 6443, sock_factory=factory, resolve=v6_lo) == "::1" and len(made) == n, "ipv6 loopback name")


def _proc_entry(root: Path, pid: int, comm: str, state: str, ppid: int, start: int, cgroup: str) -> None:
    d = root / str(pid)
    d.mkdir()
    (d / "stat").write_text(f"{pid} ({comm}) " + " ".join([state, str(ppid)] + ["0"] * 17 + [str(start), "0"]) + "\n", encoding="utf-8")
    (d / "cgroup").write_text(cgroup, encoding="utf-8")


def _self_test_runtime_proc(wd: PrivateWorkdir) -> None:
    expect(parse_proc_stat("7 (a) b) c) S 1 " + " ".join(["0"] * 17) + " 99 0") == ("S", 1, 99), "comm with ')'")
    root = wd.file("fake-proc")
    os.mkdir(root)
    cg = "0::/rk-first-pod-r1/pod-u1/ctr-abc\n"
    _proc_entry(root, 10, "pause", "S", 100, 5, cg)
    _proc_entry(root, 11, "spoof", "S", 100, 6, "0::/rk-first-pod-r1/pod-u1/ctr-abcd\n")
    _proc_entry(root, 12, "deeper", "S", 100, 7, "0::/rk-first-pod-r1/pod-u1/ctr-abc/x\n")
    _proc_entry(root, 13, "zombie", "Z", 100, 8, cg)
    _proc_entry(root, 14, "other pod", "S", 100, 9, "0::/rk-first-pod-r1/pod-u2/ctr-abc\n")
    _proc_entry(root, 15, "child", "S", 10, 10, cg)
    (root / "self").mkdir()
    got = container_processes("u1", "rustkube://abc", root)
    expect(got == [(10, 100, 5), (15, 10, 10)], f"container_processes {got}")
    expect(not container_processes("u1", "abc", root), "containerID without a runtime scheme accepted")
    expect(not container_processes("", "rustkube://abc", root), "empty pod uid accepted")
    expect(not cgroup_binds("0::/pod-u1-ctr-abc\n", "u1", "rustkube://abc"), "flattened cgroup path accepted")


def _self_test_cni(wd: PrivateWorkdir) -> None:
    """Regression (Astra R2 P1, rule 4): the gate-owned agent's --cni-conf-dir
    holds a config rk-cni discovery accepts, so `CniNetwork::ready()` is true,
    the Node can turn Ready and the SIGKILL stage is reachable."""
    cni = wd.file("cni-selftest")
    # The R2 harness handed the agent an EMPTY net.d: never network-ready.
    os.makedirs(cni / "net.d")
    try:
        discover_cni_network(cni / "net.d")
        raise RuntimeError("an empty CNI conf dir was treated as ready")
    except CheckFailed as e:
        expect("no CNI network configured" in str(e), f"empty dir: {e}")
    detail = write_cni_config(cni)
    conf = cni / "net.d" / CNI_CONF_NAME
    expect(conf.is_file() and stat.S_IMODE(os.lstat(conf).st_mode) == 0o600, f"CNI config {conf} not written privately")
    expect((cni / "bin").is_dir() and CNI_NETWORK_NAME in detail, f"write_cni_config: {detail}")
    raw = conf.read_text(encoding="utf-8")
    expect(check_cni_config(raw, CNI_CONF_NAME) == CNI_NETWORK_NAME, "written CNI config")
    obj = json.loads(raw)
    expect(obj["cniVersion"] in ("1.0.0", "1.1.0") and obj["plugins"] and obj["plugins"][0]["type"], f"conflist shape {obj}")
    expect(discover_cni_network(cni / "net.d") == CNI_NETWORK_NAME, "rk-cni discovery mirror")
    # The agent is pointed at exactly that directory.
    rt = GateRuntime.__new__(GateRuntime)
    rt.run_dir = wd.file("rt-selftest")
    flags = runtime_flags(argparse.Namespace(runtime="gate-owned", runtime_socket=None), rt, cni)
    expect(flags[flags.index("--cni-conf-dir") + 1] == str(cni / "net.d"), f"--cni-conf-dir {flags}")
    expect(flags[flags.index("--cni-bin-dir") + 1] == str(cni / "bin"), f"--cni-bin-dir {flags}")
    # The mirror rejects what rk-cni rejects (every rule it checks).
    good = cni_conflist()
    bad = {
        "not an object": "[]",
        "not JSON": "{",
        "no version": json.dumps({k: v for k, v in good.items() if k != "cniVersion"}),
        "0.4.0 only": json.dumps({**good, "cniVersion": "0.4.0"}),
        "2-part version": json.dumps({**good, "cniVersion": "1.0"}),
        "bad cniVersions entry": json.dumps({**good, "cniVersions": ["1.1.0", ""]}),
        "cniVersions not array": json.dumps({**good, "cniVersions": "1.1.0"}),
        "invalid extra version": json.dumps({**good, "cniVersions": ["1.0.0", "x.y.z"]}),
        "no name": json.dumps({k: v for k, v in good.items() if k != "name"}),
        "blank name": json.dumps({**good, "name": "  "}),
        "slash name": json.dumps({**good, "name": "a/b"}),
        "no plugins": json.dumps({k: v for k, v in good.items() if k != "plugins"}),
        "empty plugins": json.dumps({**good, "plugins": []}),
        "plugin not object": json.dumps({**good, "plugins": ["loopback"]}),
        "plugin no type": json.dumps({**good, "plugins": [{}]}),
        "plugin path type": json.dumps({**good, "plugins": [{"type": "../evil"}]}),
        "plugin dotdot type": json.dumps({**good, "plugins": [{"type": ".."}]}),
        "non-bool capability": json.dumps({**good, "plugins": [{"type": "loopback", "capabilities": {"portMappings": 1}}]}),
    }
    for what, text in bad.items():
        try:
            check_cni_config(text, CNI_CONF_NAME)
            raise RuntimeError(f"CNI config mirror accepted {what}")
        except CheckFailed:
            pass
    check_cni_config(json.dumps({**good, "cniVersion": "0.4.0", "cniVersions": ["1.1.0"]}), CNI_CONF_NAME)
    check_cni_config(json.dumps({"cniVersion": "1.1.0", "name": "single", "type": "loopback"}), "10-single.conf")
    for name, want in ((CNI_CONF_NAME, True), ("a.conf", True), ("a.json", True), (".hidden.conflist", False), (".conflist", False), ("net.yaml", False)):
        expect(is_cni_candidate_name(name) is want, f"candidate name {name}")
    # Discovery: hidden / non-candidate names are ignored, the first
    # parseable candidate (byte order) wins, a corrupt earlier one is skipped.
    d = wd.file("cni-order")
    os.makedirs(d)
    (d / ".00-hidden.conflist").write_text(json.dumps({**good, "name": "hidden"}), encoding="utf-8")
    (d / "00-notes.txt").write_text("x", encoding="utf-8")
    (d / "05-broken.conflist").write_text("{", encoding="utf-8")
    os.makedirs(d / "07-dir.conflist")
    (d / "20-late.conflist").write_text(json.dumps({**good, "name": "late"}), encoding="utf-8")
    (d / "10-first.conflist").write_text(json.dumps({**good, "name": "first"}), encoding="utf-8")
    expect(discover_cni_network(d) == "first", "CNI discovery order")
    try:
        write_cni_config(cni)
        raise RuntimeError("write_cni_config overwrote an existing config")
    except FileExistsError:
        pass


def self_test() -> int:
    # Under -O / -OO `assert` is gone: every check here is an explicit expect().
    try:
        expect(False, "probe")
        raise RuntimeError("expect() did not raise")
    except CheckFailed:
        pass
    _self_test_validators()
    _self_test_report()
    _self_test_guard_and_manifests()
    _self_test_route_ip()
    _self_test_workdir()
    _self_test_mountinfo()
    _self_test_workdir_cleanup()
    with PrivateWorkdir() as wd:
        _self_test_detach_mounts(wd)
        _self_test_gate_runtime_argv(wd)
        _self_test_kubeconfig_pinning(wd)
        _self_test_node_ownership(wd)
        _self_test_cni(wd)
        _self_test_runtime_proc(wd)
        _self_test_sigterm_teardown(wd)
    expect(not _CHILDREN, f"children left registered: {list(_CHILDREN)}")
    log(f"self-test OK (python {sys.version.split()[0]}, flags {' '.join(interpreter_flags()) or 'none'}, TMPDIR {tempfile.gettempdir()})")
    return 0


# --------------------------------------------------------------------------


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="test_first_pod_on_k3s_node.py", description=f"RustKube gate {GATE}")
    ap.add_argument("--self-test", action="store_true", help="offline checks only")
    ap.add_argument("--self-test-sigterm-child", metavar="PIDFILE", help=argparse.SUPPRESS)
    ap.add_argument("--target", choices=("local", "kubeconfig"), default="local")
    ap.add_argument("--bin-dir", help="dir with release `rustkube` (+ `rustkube-server-single` for --target local)")
    ap.add_argument("--kubeconfig", help="--target kubeconfig: admin kubeconfig of an ISOLATED test cluster")
    ap.add_argument("--test-cluster-ack", metavar="HOST", help="--target kubeconfig: the API server host, acknowledging a test cluster")
    ap.add_argument("--kubectl", help="kubectl binary (default: kubectl on PATH)")
    ap.add_argument("--node-name", help=f"Node name (default: unique per run, {NODE_PREFIX}<run-id>)")
    ap.add_argument("--node-ip", help="node InternalIP (default: source address towards the API server, same family)")
    ap.add_argument(
        "--runtime",
        choices=tuple(RUNTIME_MODES),
        help="fake (default; smoke, never counts), gate-owned (launch rustkube-anchor + rustkube-rt from --bin-dir and "
        "SIGKILL rt: the only mode that counts for the milestone), external (needs --runtime-socket; does not count)",
    )
    ap.add_argument("--runtime-socket", help="an EXTERNAL rustkube-rt socket (implies --runtime external)")
    ap.add_argument("--runtime-settle", type=float, default=5.0, help="kubelet resync time after the rt SIGKILL (s)")
    ap.add_argument("--image", help=f"pod image (default {DEFAULT_IMAGE}; {STREAMING_IMAGE} with --check-streaming)")
    ap.add_argument("--check-streaming", action="store_true", help="also require kubectl logs + exec (needs the kubelet listener)")
    ap.add_argument("--timeout", type=float, default=120.0, help="per-wait timeout (s)")
    ap.add_argument("--intolerant-wait", type=float, default=5.0, help="how long the intolerant pod must stay unscheduled (s)")
    ap.add_argument("--work-base", help="parent of the private workdir (default: TMPDIR)")
    ap.add_argument("--keep-workdir", action="store_true")
    ap.add_argument("--report", help="write the JSON report here")
    args = ap.parse_args(argv)
    if args.runtime_socket and args.runtime not in (None, "external"):
        ap.error("--runtime-socket only applies to --runtime external")
    if args.runtime == "external" and not args.runtime_socket:
        ap.error("--runtime external needs --runtime-socket")
    args.runtime = args.runtime or ("external" if args.runtime_socket else "fake")
    if args.node_name is not None and NODE_NAME_RE.match(args.node_name) is None:
        ap.error(f"--node-name {args.node_name!r} is not a DNS label/subdomain")
    if not args.self_test and not args.self_test_sigterm_child:
        if not args.bin_dir:
            ap.error("--bin-dir is required (or use run.sh, which builds the release binaries)")
        if args.target == "kubeconfig" and not (args.kubeconfig and args.test_cluster_ack):
            ap.error("--target kubeconfig needs --kubeconfig and --test-cluster-ack <API-SERVER-HOST>")
        if args.target == "local" and (args.kubeconfig or args.test_cluster_ack):
            ap.error("--kubeconfig / --test-cluster-ack only apply to --target kubeconfig")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_test_sigterm_child:
        return _sigterm_child(args.self_test_sigterm_child)
    if args.self_test:
        return self_test()
    with open(os.devnull, "w") as dn, contextlib.redirect_stdout(dn):
        self_test()
    install_signal_handlers()
    try:
        return run_live(args)
    except Interrupted as e:
        log(f"interrupted by signal {e.signum}: children torn down, workdir removed")
        return 128 + e.signum
    finally:
        teardown_all()


if __name__ == "__main__":
    sys.exit(main())
