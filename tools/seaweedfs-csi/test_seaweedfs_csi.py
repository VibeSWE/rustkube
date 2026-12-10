#!/usr/bin/env python3
"""Phase-2 test-gate `test-seaweedfs-csi`: Unmodified SeaweedFS CSI driver works.

Graph exit criteria (docs/build-graph/graph.yaml): dynamic provisioning end to
end, pod restart remounts, external-provisioner leader election stable; the
deliverable also names resize. Pinned upstream artefacts live in the sibling
`versions.json` (unmodified upstream images by tag@digest, rendered from the
seaweedfs-csi-driver Helm chart 0.2.47 / app v1.4.40 templates).

Each run owns a fresh random token. Everything it creates carries that token
as a label, is created with `kubectl create` (never apply), and is recorded in
an ownership ledger with its server-assigned uid. Teardown only deletes ledger
entries whose live object still carries the token, and every DELETE sends a
uid precondition, so a run can never remove a foreign namespace, StorageClass,
CSIDriver or ClusterRole even if a same-named object appears mid-run.

Verdicts the run records (all must pass, plus RustKube identity without
--allow-control, for `counts_for_gate`):

  1. csi_driver_registered  CSINode of every node running the node plugin
                            lists `seaweedfs-csi-driver` with nodeID == node.
  2. pvc_bound              dynamic PVC -> provisioned PV (csi driver, our
                            StorageClass, claimRef.uid = the PVC uid recorded
                            at creation), both Bound.
  3. writer_payload         writer Pod (uid recorded at creation) mounts the
                            PVC, writes a random payload and reports its
                            SHA-256 + size and its own /proc/self/mountinfo
                            record for /data (must be `fuse.seaweedfs`); the
                            run's filer API independently serves the same
                            bytes; after the Pod is deleted the CSI
                            VolumeAttachment is detached (and, node-local, no
                            host SeaweedFS mount of that Pod remains).
  4. reader_payload         a new reader Pod mounts the same PVC through the
                            same SeaweedFS source and reads back the
                            byte-identical payload; unpublish proven likewise.
  5. volume_expansion       PV + PVC capacities captured before the resize are
                            below the target; after a uid/resourceVersion
                            preconditioned patch the SAME PV uid and PVC uid
                            grow to >= the target.
  6. leader_election_stable external-provisioner Lease sampled across the
                            whole window: one holder, same object, no
                            transitions, renewTime never older than
                            leaseDurationSeconds, 0 restarts.
  7. pv_reclaimed           deleting the PVC deletes the PV (NotFound) AND the
                            backing SeaweedFS directory + payload (filer 404)
                            while the run's filer is still up.
  8. teardown_clean         namespace and every cluster-scoped object of the
                            run are gone (transient API errors retried, every
                            ledger item attempted); PVs whose claimRef.uid is
                            our PVC uid are found even if binding never
                            completed; CSINode no longer lists the driver.

Before anything is created the run refuses to share the driver: an existing
CSIDriver, CSINode registration, StorageClass, PV, PVC or VolumeAttachment
using `seaweedfs-csi-driver` aborts the run.

SIGTERM / SIGINT (both modes) cancel the run: teardown still runs (bounded,
shielded from further signals), the verdict is FAIL and the exit status is
128 + signum. The report file is published atomically BEFORE the stdout copy,
and its `exit_code` is always the process exit status. A signal that arrives
after the report was renamed into place (the commit) is only recorded: the
destination never shows a second verdict.

Modes:
  --kubeconfig <path>       an existing cluster (RustKube unless
                            --allow-control, which runs but never counts,
                            even if the target reports RustKube identity).
  --node-local --bin-dir D  as root: start the release rustkube-server-single
                            (`server --single-node`, API on 0.0.0.0 with a
                            non-loopback --node-ip) in an exclusively created
                            run dir under a trusted base; kubelet/CSI paths
                            are derived from its --data-dir. The verdict is
                            finalized only after server shutdown, descendant,
                            cgroup, mount and run-dir checks; any forced kill,
                            nonzero exit, leftover process / cgroup / mount /
                            run dir flips it to FAIL.

Runtime verdicts never rely on Python `assert` (safe under -O / -OO).
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import ctypes
import dataclasses
import datetime
import errno
import fcntl
import hashlib
import inspect
import json
import os
import pathlib
import re
import secrets
import selectors
import signal
import socket
import stat
import subprocess
import sys
import time
from typing import Any, Callable

GATE = "test-seaweedfs-csi"
TOOL_DIR = pathlib.Path(__file__).resolve().parent
VERSIONS_PATH = TOOL_DIR / "versions.json"

DRIVER_NAME = "seaweedfs-csi-driver"
GATE_LABEL = "rustkube.io/test-gate"
RUN_TOKEN_LABEL = "rustkube.io/seaweedfs-csi-run"
MANAGED_BY_LABEL = "app.kubernetes.io/managed-by"
MANAGED_BY = "rustkube-seaweedfs-csi-gate"
NAMESPACE_PREFIX = "rk-swfs-csi-"
RELEASE_PREFIX = "swfs-"
TOKEN_RE = re.compile(r"^[0-9a-f]{10}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# RustKube's /version answers with these fixed fields (rk-apiserver discovery.rs).
RUSTKUBE_IDENTITY = {"compiler": "rustc", "gitCommit": "rustkube"}

# versions.json image key -> the only upstream repository it may point at.
UPSTREAM_REPOS = {
    "seaweedfs": "docker.io/chrislusf/seaweedfs",
    "csi_plugin": "docker.io/chrislusf/seaweedfs-csi-driver",
    "mount_service": "docker.io/chrislusf/seaweedfs-mount",
    "csi_provisioner": "registry.k8s.io/sig-storage/csi-provisioner",
    "csi_resizer": "registry.k8s.io/sig-storage/csi-resizer",
    "csi_attacher": "registry.k8s.io/sig-storage/csi-attacher",
    "csi_node_driver_registrar": "registry.k8s.io/sig-storage/csi-node-driver-registrar",
    "csi_livenessprobe": "registry.k8s.io/sig-storage/livenessprobe",
    "busybox": "docker.io/library/busybox",
}

# Leases the unmodified sidecars take in --leader-election-namespace.
PROVISIONER_LEASE = DRIVER_NAME  # external-provisioner: driver name, '/' -> '-'
INFO_LEASES = (
    f"external-attacher-leader-{DRIVER_NAME}",
    f"external-resizer-{DRIVER_NAME}",
)

PAYLOAD_FILE = "payload.bin"
PAYLOAD_LINE_RE = re.compile(r"^RK_SWFS_(SHA256|SIZE)=(\S*)\s*$", re.MULTILINE)
MOUNTINFO_LINE_RE = re.compile(r"^RK_SWFS_MOUNTINFO=(.*)$", re.MULTILINE)
READY_MARKER = "RK_SWFS_READY=1"
FILER_LINE_RE = re.compile(r"^RK_SWFS_FILER_([0-9]+)=(\S+) (\S+)\s*$", re.MULTILINE)
FILER_DATA_RE = re.compile(r"^RK_SWFS_FILER_(SHA256|SIZE)_([0-9]+)=(\S*)\s*$", re.MULTILINE)
FILER_DONE_RE = re.compile(r"^RK_SWFS_FILER_DONE=([0-9]+)\s*$", re.MULTILINE)
FILER_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
# `weed mount` (go-fuse Name "seaweedfs") shows up as this fstype in mountinfo.
CSI_FUSE_FSTYPE = b"fuse.seaweedfs"
KUBECTL_REASON_RE = re.compile(r"Error from server \(([A-Za-z]+)\)")
REASON_CODES = {
    "NotFound": 404,
    "AlreadyExists": 409,
    "Conflict": 409,
    "Forbidden": 403,
    "Unauthorized": 401,
    "Invalid": 422,
    "BadRequest": 400,
    "TooManyRequests": 429,
    "InternalError": 500,
    "ServiceUnavailable": 503,
    "Timeout": 504,
    "ServerTimeout": 504,
}
# Retried by teardown (500 also covers client-side transport failures).
TRANSIENT_CODES = frozenset({429, 500, 502, 503, 504})
QUANTITY_RE = re.compile(r"^([0-9]+)(Ki|Mi|Gi|Ti|k|M|G|T)?$")
QUANTITY_MULT = {
    None: 1,
    "Ki": 1 << 10,
    "Mi": 1 << 20,
    "Gi": 1 << 30,
    "Ti": 1 << 40,
    "k": 10**3,
    "M": 10**6,
    "G": 10**9,
    "T": 10**12,
}

SERVER_BINS = ("rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch")
RUN_DIR_PREFIX = "r-"
RUN_DIR_TOKEN_BYTES = 4
DEFAULT_WORK_DIR = "/var/lib/rkcsi"
DEFAULT_KUBELET_ROOT = "/var/lib/kubelet"
UNIX_PATH_MAX = 107  # Linux struct sockaddr_un.sun_path is 108 bytes including NUL
CGROUP_ROOT = "/sys/fs/cgroup"
PR_SET_CHILD_SUBREAPER = 36
MNT_DETACH = 2

CRITERIA = (
    "csi_driver_registered",
    "pvc_bound",
    "writer_payload",
    "reader_payload",
    "volume_expansion",
    "leader_election_stable",
    "pv_reclaimed",
    "teardown_clean",
)


# Indirection so unit tests drive time without real sleeps.
CLOCK: Callable[[], float] = time.monotonic
SLEEP: Callable[[float], None] = time.sleep


class VerificationError(RuntimeError):
    """Explicit gate failure (never elided by -O / -OO)."""


class UsageError(VerificationError):
    """CLI / startup configuration error (exits 2)."""


class FatalError(VerificationError):
    """A failure no amount of waiting can fix: `wait_until` re-raises it at once."""


class OwnershipError(FatalError):
    """The run does not own an object it would otherwise touch."""


class Cancelled(Exception):
    """SIGTERM / SIGINT: unwinds the run into its bounded teardown.

    Deliberately not a VerificationError so `wait_until` never swallows it."""

    def __init__(self, signame: str) -> None:
        super().__init__(f"cancelled by {signame}")
        self.signame = signame


class SignalGuard:
    """Routes SIGTERM / SIGINT into `Cancelled` exactly once.

    Inside `shielded()` (teardown, node-local cleanup, finalization +
    publication) a signal is only recorded, so cleanup always runs to
    completion; any recorded signal fails the verdict.

    Inside `deferred()` (an ownership transfer: a create committed by the
    server / kernel and the record that lets cleanup find it; a child's whole
    lifecycle) a signal is held and raised as `Cancelled` only when the block
    exits normally, so a signal can never land between "created" and
    "recorded".

    `cancellable(level)` is the only way back to "raise now": it lifts ONE
    `shielded()` / `deferred()` level for its block (a held signal is raised
    on entry). Every region that must not be skipped (teardown, group drain,
    finalization) is therefore armed BEFORE the cancellable work starts and
    stays armed after it ends: there is no instant between "the work
    unwound" and "the cleanup is guarded" where a first signal could land.
    Once a `Cancelled` has been raised every later signal is only recorded,
    so the counters stop mattering at that point."""

    SIGNALS = (signal.SIGTERM, signal.SIGINT)

    def __init__(self) -> None:
        self.received: list[str] = []
        self._shield = 0
        self._defer = 0
        self._pending: str | None = None
        self._raised = False
        self._previous: dict[int, Any] = {}

    def handle(self, signum: int, _frame: Any = None) -> None:
        name = signal.Signals(signum).name
        self.received.append(name)
        if self._raised:
            return
        if self._shield or self._defer:
            if self._pending is None:
                self._pending = name
            return
        self._raised = True
        raise Cancelled(name)

    def install(self) -> None:
        for sig in self.SIGNALS:
            self._previous[int(sig)] = signal.signal(sig, self.handle)

    def restore(self) -> None:
        for sig, prev in self._previous.items():
            signal.signal(sig, prev)
        self._previous.clear()

    def absorb(self) -> None:
        """From now on signals are only recorded (the verdict is published)."""
        self._raised = True

    def _raise_pending(self) -> None:
        if self._defer == 0 and self._shield == 0 and self._pending is not None and not self._raised:
            name, self._pending = self._pending, None
            self._raised = True
            raise Cancelled(name)

    @contextlib.contextmanager
    def shielded(self) -> Any:
        self._shield += 1
        try:
            yield
        finally:
            self._shield -= 1

    @contextlib.contextmanager
    def deferred(self) -> Any:
        self._defer += 1
        try:
            yield
        finally:
            self._defer -= 1
        # Only reached when the block completed: the handle is registered.
        self._raise_pending()

    @contextlib.contextmanager
    def cancellable(self, level: str) -> Any:
        """Lift exactly one enclosing `shielded()` ("shield") or `deferred()`
        ("defer") level for the block. Outer levels stay in force, so a
        kubectl call made from a shielded teardown is never cancelled."""
        check(level in ("shield", "defer"), f"unknown signal guard level {level!r}")
        attr = "_shield" if level == "shield" else "_defer"
        lifted = getattr(self, attr) > 0
        if lifted:
            setattr(self, attr, getattr(self, attr) - 1)
        try:
            self._raise_pending()
            yield
        finally:
            if lifted:
                setattr(self, attr, getattr(self, attr) + 1)


@contextlib.contextmanager
def blocked_signals() -> Any:
    """Kernel-level block of SIGTERM / SIGINT for an atomic commit.

    `signal.pthread_sigmask` runs the Python handlers of signals that already
    arrived before it returns, so on entry the guard's record is complete; a
    signal arriving inside the block is held by the kernel and either handed
    to the guard by `collect_held_signals()` (before the commit decision) or
    delivered after the block, when the guard already absorbs it. (A
    single-threaded process: the CLI never starts threads.)"""
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, set(SignalGuard.SIGNALS))
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def collect_held_signals() -> None:
    """Inside `blocked_signals()`: record every SIGTERM / SIGINT the kernel is
    holding (shielded, so recorded only)."""
    while True:
        info = signal.sigtimedwait(set(SignalGuard.SIGNALS), 0)
        if info is None:
            return
        SIGNALS.handle(info.si_signo)


def signalled_before_cutoff(seen: int) -> bool:
    """R6 P1-3: THE commit cutoff. Called inside `blocked_signals()` as the
    last step before `os.replace` (nothing but that one syscall follows it).

    Every held SIGTERM / SIGINT is collected (`collect_held_signals`, which
    consumes them via sigtimedwait), then the kernel's pending set is read one
    final time (`signal.sigpending()`), so a signal that arrives after the
    collection is still seen here. True: some signal arrived since the
    verdict snapshot that recorded `seen` signals -- the staged verdict must
    be discarded, never renamed into place. A signal arriving after this read
    (i.e. during os.replace, the directory fsync or close) is part of the
    committed section: it is absorbed and never changes the published
    verdict or the exit status."""
    collect_held_signals()
    if signal.sigpending() & set(SignalGuard.SIGNALS):  # R6 P1-3: arrived after the collection
        return True
    return len(SIGNALS.received) != seen


SIGNALS = SignalGuard()


class ApiError(VerificationError):
    """A Kubernetes API call failed with an HTTP-like code + reason."""

    def __init__(self, code: int, reason: str, message: str) -> None:
        super().__init__(f"HTTP {code} ({reason}): {message}")
        self.code = code
        self.reason = reason


def check(condition: bool, message: str) -> None:
    """Runtime check replacement for `assert` (-O safe)."""
    if not condition:
        raise VerificationError(message)


def log(msg: str) -> None:
    sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] [seaweedfs-csi] {msg}\n")
    sys.stderr.flush()


# ---------------------------------------------------------------------------
# Pins
# ---------------------------------------------------------------------------


def load_versions(path: pathlib.Path = VERSIONS_PATH) -> dict[str, Any]:
    """Load and validate versions.json: every image is digest-pinned upstream."""
    data = json.loads(path.read_text(encoding="utf-8"))
    check(isinstance(data, dict), "versions.json must be an object")
    check(data.get("gate") == GATE, f"versions.json gate must be {GATE!r}")
    check(data.get("driver_name") == DRIVER_NAME, f"versions.json driver_name must be {DRIVER_NAME!r}")
    images = data.get("images")
    check(isinstance(images, dict), "versions.json images must be an object")
    check(
        set(images) == set(UPSTREAM_REPOS),
        f"versions.json images keys {sorted(images)} != {sorted(UPSTREAM_REPOS)}",
    )
    for key, want_repo in UPSTREAM_REPOS.items():
        entry = images[key]
        check(isinstance(entry, dict), f"images.{key} must be an object")
        check(
            entry.get("repository") == want_repo,
            f"images.{key}.repository must be unmodified upstream {want_repo!r} (got {entry.get('repository')!r})",
        )
        tag = entry.get("tag")
        check(
            isinstance(tag, str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", tag) is not None,
            f"images.{key}.tag invalid: {tag!r}",
        )
        digest = entry.get("digest")
        check(
            isinstance(digest, str) and DIGEST_RE.match(digest) is not None,
            f"images.{key}.digest must be sha256:<64 hex> (got {digest!r})",
        )
    csi_tag = images["csi_plugin"]["tag"]
    check(
        images["mount_service"]["tag"] == csi_tag,
        "seaweedfs-mount and seaweedfs-csi-driver must share the chart appVersion tag",
    )
    check(
        data.get("upstream", {}).get("seaweedfs_csi_driver", {}).get("helm_chart_app_version") == csi_tag,
        "chart appVersion must equal the pinned seaweedfs-csi-driver tag",
    )
    return data


def image_ref(versions: dict[str, Any], key: str) -> str:
    entry = versions["images"][key]
    return f"{entry['repository']}:{entry['tag']}@{entry['digest']}"


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------


def evaluate_identity(version: Any, allow_control: bool) -> dict[str, Any]:
    """Classify the target from `GET /version`.

    RustKube must report compiler == "rustc" and gitCommit == "rustkube".
    Anything else is a control cluster: refused unless `allow_control`, and
    even then the report can never count for the gate.
    """
    fields = version if isinstance(version, dict) else {}
    observed = {k: fields.get(k) for k in ("gitVersion", "gitCommit", "compiler", "platform")}
    is_rustkube = all(fields.get(k) == v for k, v in RUSTKUBE_IDENTITY.items())
    if allow_control:
        # --allow-control is a control run by definition: it never counts,
        # whatever /version reports.
        target = "rustkube" if is_rustkube else "control"
        return {"target": target, "counts_for_gate": False, "allow_control": True, "version": observed}
    if is_rustkube:
        return {"target": "rustkube", "counts_for_gate": True, "allow_control": False, "version": observed}
    raise VerificationError(
        "target is not RustKube (/version must report compiler='rustc' and "
        f"gitCommit='rustkube'; got {observed}); pass --allow-control for a non-counting control run"
    )


# ---------------------------------------------------------------------------
# Names, labels, ownership
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class RunNames:
    token: str
    namespace: str
    release: str
    storage_class: str
    pvc: str
    payload_cm: str
    writer: str
    reader: str


def new_run_token() -> str:
    return secrets.token_hex(5)


def run_names(token: str) -> RunNames:
    check(TOKEN_RE.match(token) is not None, f"invalid run token {token!r}")
    release = f"{RELEASE_PREFIX}{token}"
    return RunNames(
        token=token,
        namespace=f"{NAMESPACE_PREFIX}{token}",
        release=release,
        storage_class=f"{release}-storage",
        pvc="swfs-data",
        payload_cm="swfs-payload",
        writer="swfs-writer",
        reader="swfs-reader",
    )


def owned_labels(token: str) -> dict[str, str]:
    return {GATE_LABEL: GATE, RUN_TOKEN_LABEL: token, MANAGED_BY_LABEL: MANAGED_BY}


def owned_by_run(obj: Any, token: str, uid: str | None) -> bool:
    """True only for the exact object this run created (labels + uid)."""
    if not isinstance(obj, dict):
        return False
    meta = obj.get("metadata") or {}
    labels = meta.get("labels") or {}
    if labels.get(RUN_TOKEN_LABEL) != token or labels.get(GATE_LABEL) != GATE:
        return False
    if not uid or meta.get("uid") != uid:
        return False
    return True


# kind -> (api prefix, plural, namespaced)
KINDS: dict[str, tuple[str, str, bool]] = {
    "Namespace": ("/api/v1", "namespaces", False),
    "ServiceAccount": ("/api/v1", "serviceaccounts", True),
    "Service": ("/api/v1", "services", True),
    "ConfigMap": ("/api/v1", "configmaps", True),
    "PersistentVolumeClaim": ("/api/v1", "persistentvolumeclaims", True),
    "PersistentVolume": ("/api/v1", "persistentvolumes", False),
    "Pod": ("/api/v1", "pods", True),
    "Node": ("/api/v1", "nodes", False),
    "Deployment": ("/apis/apps/v1", "deployments", True),
    "DaemonSet": ("/apis/apps/v1", "daemonsets", True),
    "ClusterRole": ("/apis/rbac.authorization.k8s.io/v1", "clusterroles", False),
    "ClusterRoleBinding": ("/apis/rbac.authorization.k8s.io/v1", "clusterrolebindings", False),
    "Role": ("/apis/rbac.authorization.k8s.io/v1", "roles", True),
    "RoleBinding": ("/apis/rbac.authorization.k8s.io/v1", "rolebindings", True),
    "StorageClass": ("/apis/storage.k8s.io/v1", "storageclasses", False),
    "CSIDriver": ("/apis/storage.k8s.io/v1", "csidrivers", False),
    "CSINode": ("/apis/storage.k8s.io/v1", "csinodes", False),
    "VolumeAttachment": ("/apis/storage.k8s.io/v1", "volumeattachments", False),
    "Lease": ("/apis/coordination.k8s.io/v1", "leases", True),
}


def object_path(kind: str, name: str, namespace: str | None = None) -> str:
    check(kind in KINDS, f"unknown kind {kind!r}")
    prefix, plural, namespaced = KINDS[kind]
    check(bool(name) and "/" not in name, f"invalid object name {name!r}")
    if namespaced:
        check(bool(namespace) and "/" not in str(namespace), f"{kind}/{name} needs a namespace")
        return f"{prefix}/namespaces/{namespace}/{plural}/{name}"
    return f"{prefix}/{plural}/{name}"


def is_cluster_scoped(kind: str) -> bool:
    return not KINDS[kind][2]


@dataclasses.dataclass
class LedgerEntry:
    kind: str
    name: str
    uid: str
    path: str


class OwnershipLedger:
    """Namespace + cluster-scoped objects this run created (create order)."""

    def __init__(self, token: str) -> None:
        self.token = token
        self.entries: list[LedgerEntry] = []
        self.pending: list[tuple[str, str, str]] = []  # (kind, name, path) recorded BEFORE create

    def mark_pending(self, obj: dict[str, Any]) -> tuple[str, str, str]:
        kind = str(obj.get("kind") or "")
        meta = obj.get("metadata") or {}
        name = str(meta.get("name") or "")
        check(is_cluster_scoped(kind), f"ledger only tracks cluster-scoped objects, not {kind}")
        check(
            (meta.get("labels") or {}).get(RUN_TOKEN_LABEL) == self.token,
            f"pending {kind}/{name} does not carry this run's token label",
        )
        path = object_path(kind, name)
        item = (kind, name, path)
        if item not in self.pending and not any(e.path == path for e in self.entries):
            self.pending.append(item)
        return item

    def clear_pending(self, path: str) -> None:
        self.pending = [p for p in self.pending if p[2] != path]

    def record(self, created: dict[str, Any]) -> LedgerEntry:
        kind = created.get("kind", "")
        meta = created.get("metadata") or {}
        name = meta.get("name", "")
        uid = meta.get("uid", "")
        check(is_cluster_scoped(kind), f"ledger only tracks cluster-scoped objects, not {kind}")
        check(bool(uid), f"created {kind}/{name} has no uid")
        check(
            (meta.get("labels") or {}).get(RUN_TOKEN_LABEL) == self.token,
            f"created {kind}/{name} does not carry this run's token label",
        )
        path = object_path(kind, name)
        # Ownership transfer: the confirmed entry is appended BEFORE the
        # pending intent is cleared, and signals are held across both, so at
        # every instant the object is in `entries` or `pending`.
        with SIGNALS.deferred():
            entry = next((e for e in self.entries if e.path == path and e.uid == uid), None)
            if entry is None:
                entry = LedgerEntry(kind=kind, name=name, uid=uid, path=path)
                self.entries.append(entry)
            self.clear_pending(path)
        return entry

    def find(self, kind: str) -> LedgerEntry | None:
        for e in self.entries:
            if e.kind == kind:
                return e
        return None

    def as_report(self) -> list[dict[str, str]]:
        return [dataclasses.asdict(e) for e in self.entries]


# ---------------------------------------------------------------------------
# kubectl-backed API
# ---------------------------------------------------------------------------


def classify_kubectl_error(stderr: str) -> tuple[int, str]:
    """Only a server-reported reason maps to a code: a client-side error such
    as `context "x" not found` must never read as an object being gone."""
    m = KUBECTL_REASON_RE.search(stderr or "")
    if m:
        reason = m.group(1)
        return REASON_CODES.get(reason, 500), reason
    return 500, "Unknown"


PGROUP_TERM_GRACE_S = 5.0
PGROUP_KILL_GRACE_S = 5.0


def peek_exit(pid: int) -> int | None:
    """Exit status of our child `pid` WITHOUT reaping it (waitid WEXITED |
    WNOWAIT): None while it runs, -signum if it was killed.

    An unreaped (zombie) leader keeps its pid -- and so its process-group and
    session id -- from being recycled, which is the only thing that makes
    signalling or matching that group / session by number safe. Raises
    ChildProcessError once it has been reaped (by anyone): from then on the
    number proves nothing."""
    res = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
    if res is None or res.si_pid == 0:
        return None
    return res.si_status if res.si_code == os.CLD_EXITED else -res.si_status


ProcRow = tuple[bytes, int, int, int, "int | None"]


def _parse_stat(raw: bytes) -> ProcRow | None:
    """(state, ppid, pgrp, session, starttime) of one /proc/<pid>/stat (comm
    may hold ') '); starttime (field 22) is None when the line is short."""
    rest = raw[raw.rfind(b")") + 2 :].split()
    if len(rest) < 4:
        return None
    start = int(rest[19]) if len(rest) > 19 else None
    return (rest[0], int(rest[1]), int(rest[2]), int(rest[3]), start)


def proc_stat_rows(proc_dir: str = "/proc") -> dict[int, ProcRow]:
    """pid -> (state, ppid, pgrp, session, starttime) from /proc/<pid>/stat.

    R5 P1-4: only "this pid is gone" (ENOENT / ESRCH) skips an entry. Any
    other error (EACCES, EIO, an entry that is not a readable file, ...)
    raises: an unreadable process may be a live member of a group we must
    prove empty, so it is never read as an exit."""
    rows: dict[int, ProcRow] = {}
    for entry in os.listdir(proc_dir):
        if not entry.isdigit():
            continue
        try:
            with open(f"{proc_dir}/{entry}/stat", "rb") as fh:
                raw = fh.read()
        except (FileNotFoundError, ProcessLookupError):  # R5 P1-4: exited meanwhile, nothing else
            continue
        row = _parse_stat(raw)
        if row is not None:  # an empty read: the task is already gone
            rows[int(entry)] = row
    return rows


def proc_starttime(pid: int, proc_dir: str = "/proc") -> int | None:
    """Kernel start time (clock ticks since boot) of `pid`; None once the pid
    is gone. Unreadable / malformed entries raise (fail closed)."""
    try:
        with open(f"{proc_dir}/{pid}/stat", "rb") as fh:
            raw = fh.read()
    except (FileNotFoundError, ProcessLookupError):
        return None
    row = _parse_stat(raw)
    if row is None:
        return None
    check(row[4] is not None, f"/proc/{pid}/stat has no starttime field")
    return row[4]


def _dead(state: bytes) -> bool:
    return state in (b"Z", b"X")


def has_live_threads(pid: int, proc_dir: str = "/proc") -> bool:
    """R6 P1-5: does `pid` -- whose top-level /proc/<pid>/stat reads Z / X --
    still run any thread? The top-level stat reports the MAIN thread only: a
    process whose main thread exited (pthread_exit) while its workers keep
    running reads as a zombie there, and its worker tids never appear in the
    top-level /proc listing. Every /proc/<pid>/task/<tid>/stat is read; any
    live (non Z / X) thread means the process is alive. Only ENOENT / ESRCH
    (the process or that thread is gone) are skipped; any other error
    (EACCES, EIO, ...) propagates, so it is never read as "dead"."""
    try:
        tids = os.listdir(f"{proc_dir}/{pid}/task")
    except (FileNotFoundError, ProcessLookupError):
        return False
    for tid in tids:
        if not tid.isdigit():
            continue
        try:
            with open(f"{proc_dir}/{pid}/task/{tid}/stat", "rb") as fh:
                raw = fh.read()
        except (FileNotFoundError, ProcessLookupError):
            continue
        row = _parse_stat(raw)
        if row is not None and not _dead(row[0]):
            return True
    return False


def live_group_members(pgid: int, leader: int, proc_dir: str = "/proc") -> list[int]:
    """Live members of process group `pgid` other than its leader. Only
    meaningful while the leader is our UNREAPED child (the group id cannot be
    recycled; the kernel also withholds a thread-group leader's exit status
    from waitid until its last thread exits, so `peek_exit` covers the
    leader's own threads). A member whose main thread reads Z / X still
    counts as live while any of its threads runs (R6 P1-5). Truly dead
    members that are our children (node-local: we are the child subreaper)
    are reaped by their own pid, never by group, so the leader itself is
    never reaped here."""
    out = []
    for pid, (state, _ppid, pgrp, _sid, _start) in proc_stat_rows(proc_dir).items():
        if pid == leader or pgrp != pgid:
            continue
        if _dead(state):
            if has_live_threads(pid, proc_dir):  # R6 P1-5: Z main thread, live workers
                out.append(pid)
                continue
            with contextlib.suppress(ChildProcessError, OSError):
                os.waitpid(pid, os.WNOHANG)
            continue
        out.append(pid)
    return out


def group_has_live_members(pgid: int, leader: int) -> bool:
    """R5 P1-4: does process group `pgid` (led by our UNREAPED child `leader`)
    have any live member besides the leader? Decided on a FROZEN group.

    A plain /proc scan is not a snapshot: a member can fork a successor and
    exit between `listdir("/proc")` and the read of its `stat`, so the scan
    sees neither. `killpg(pgid, 0)` cannot settle it either: the unreaped
    (zombie) leader is itself still a group member, so it never fails with
    ESRCH while the group id is pinned. Instead the whole group is stopped
    first: `killpg(SIGSTOP)` is delivered atomically against fork (a child
    forked concurrently inherits the group-wide signal), and a stopped
    process can neither fork nor exit, so the scan that follows sees every
    member. The group is continued afterwards (SIGKILL still reaches a
    stopped process; SIGTERM is delivered once it continues). ESRCH from the
    SIGSTOP means even the leader is gone (reaped elsewhere): it propagates,
    so the caller fails closed."""
    os.killpg(pgid, signal.SIGSTOP)  # R5 P1-4: freeze before the scan
    try:
        return bool(live_group_members(pgid, leader))
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pgid, signal.SIGCONT)


def drain_pipes_unreaped(proc: Any, data: bytes | None, timeout: float | None) -> tuple[bytes, bytes]:
    """`communicate()` WITHOUT its final wait(): feed stdin, read stdout and
    stderr to EOF, then wait for the leader to exit -- without reaping it
    (`peek_exit`). Raises subprocess.TimeoutExpired at the deadline."""
    deadline = None if timeout is None else time.monotonic() + timeout

    def remaining() -> float | None:
        if deadline is None:
            return None
        left = deadline - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired(proc.args, timeout or 0.0)
        return left

    chunks: dict[int, list[bytes]] = {proc.stdout.fileno(): [], proc.stderr.fileno(): []}
    pending = memoryview(data) if data else None
    with selectors.DefaultSelector() as sel:
        if proc.stdin is not None:
            if pending:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin.fileno(), selectors.EVENT_WRITE)
            else:
                proc.stdin.close()
        for fh in (proc.stdout, proc.stderr):
            sel.register(fh.fileno(), selectors.EVENT_READ)
        while sel.get_map():
            for key, _ in sel.select(remaining()):
                fd = key.fd
                if proc.stdin is not None and not proc.stdin.closed and fd == proc.stdin.fileno():
                    try:
                        n = os.write(fd, pending[:65536]) if pending else 0
                        pending = pending[n:] if pending else None
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        pending = None
                    if not pending:
                        sel.unregister(fd)
                        proc.stdin.close()
                    continue
                buf = os.read(fd, 65536)
                if buf:
                    chunks[fd].append(buf)
                else:
                    sel.unregister(fd)
    while peek_exit(proc.pid) is None:
        remaining()
        time.sleep(0.002)
    return b"".join(chunks[proc.stdout.fileno()]), b"".join(chunks[proc.stderr.fileno()])


class GroupDrainUnproven(FatalError):
    """R6 P1-6: the full TERM -> KILL escalation ran, but the group could
    never be proven empty because /proc could not be read."""


def stop_owned_group(proc: Any, *, term_grace_s: float, kill_grace_s: float) -> bool:
    """Stop the process group of our child `proc` (leader of its own session).

    The leader stays UNREAPED throughout, so its group id can never be
    recycled under a signal: the group is SIGTERMed, then SIGKILLed, until
    the leader has exited and no other live member remains, and only then is
    the leader reaped -- exactly once, as the final step. True when that is
    confirmed; False if anything survived SIGKILL (the leader is then left
    unreaped). ChildProcessError if someone else reaped the leader.

    R6 P1-6: a /proc read error (EACCES, EIO, ...) during a group scan is
    never allowed to abort the escalation: the scan reads as "may still have
    live members", SIGTERM and then SIGKILL still go to the pinned group, and
    if no later scan proves it empty, `GroupDrainUnproven` (carrying the
    /proc error) is raised with the leader left unreaped."""
    pid = proc.pid
    scan_errors: list[str] = []

    def quiet() -> bool:
        if peek_exit(pid) is None:
            return False
        try:
            return not group_has_live_members(pid, pid)
        except (ChildProcessError, ProcessLookupError):
            raise  # the leader is gone: the group id is no longer ours to signal
        except Exception as exc:  # noqa: BLE001 - R6 P1-6: unproven, keep escalating
            scan_errors.append(f"{type(exc).__name__}: {exc}")
            return False

    for sig, grace in ((None, 0.0), (signal.SIGTERM, term_grace_s), (signal.SIGKILL, kill_grace_s)):
        if sig is not None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(pid, sig)
        deadline = time.monotonic() + grace
        while True:
            if quiet():
                proc.wait()  # the one and only reap of the leader
                return True
            if time.monotonic() >= deadline:
                break
            time.sleep(0.02)
    if scan_errors:
        raise GroupDrainUnproven(f"group {pid} signalled TERM + KILL but never proven empty: /proc scan failed: {scan_errors[-1]}")
    return False


def run_owned(
    argv: list[str],
    *,
    input: str | None = None,  # noqa: A002 - subprocess.run-compatible
    capture_output: bool = True,
    text: bool = True,
    timeout: float | None = None,
    check: bool = False,
    term_grace_s: float | None = None,
    kill_grace_s: float | None = None,
) -> subprocess.CompletedProcess[str]:
    """`subprocess.run` replacement that owns the command's process group.

    The command starts in its own session (`start_new_session=True`), so
    kubectl and everything it spawns (exec credential helpers, ...) share one
    process group. ONE signal deferral spans the child's whole lifecycle --
    spawn, pipe drain, group check, SIGTERM -> SIGKILL group drain, final
    leader reap -- and only the wait for the command itself is cancellable:
    a signal anywhere else is held until the group is confirmed gone and the
    leader reaped, then raised. The leader is never reaped before the group
    is confirmed empty (`stop_owned_group`)."""
    del capture_output, check  # always captured, never raises on rc
    term_grace_s = PGROUP_TERM_GRACE_S if term_grace_s is None else term_grace_s
    kill_grace_s = PGROUP_KILL_GRACE_S if kill_grace_s is None else kill_grace_s
    data = input.encode("utf-8") if isinstance(input, str) else input
    proc: Any = None
    out = err = b""
    rc: int | None = None
    with SIGNALS.deferred():  # R4 P1-2: the whole child lifecycle, Popen .. final reap
        primary: BaseException | None = None
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            with SIGNALS.cancellable("defer"):  # only the wait for the command
                out, err = drain_pipes_unreaped(proc, data, timeout)
        except BaseException as exc:  # noqa: BLE001 - re-raised below, once the group is gone
            primary = exc
        if proc is not None:
            stop_error: BaseException | None = None
            try:
                drained = stop_owned_group(proc, term_grace_s=term_grace_s, kill_grace_s=kill_grace_s)
            except Exception as exc:  # noqa: BLE001 - e.g. leader reaped by someone else
                drained, stop_error = False, exc
            for fh in (proc.stdin, proc.stdout, proc.stderr):
                if fh is not None:
                    with contextlib.suppress(OSError):
                        fh.close()
            if not drained and not isinstance(primary, Cancelled):
                raise FatalError(f"process group of {argv[0]} not confirmed gone: {stop_error or 'survived SIGKILL'}") from (
                    primary or stop_error
                )
            rc = proc.returncode
        if primary is not None:
            raise primary
    if text:
        return subprocess.CompletedProcess(argv, rc, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))
    return subprocess.CompletedProcess(argv, rc, out, err)  # type: ignore[arg-type]


class KubectlApi:
    """Minimal API surface over the user's kubectl + kubeconfig."""

    def __init__(
        self,
        kubectl: str,
        kubeconfig: str,
        runner: Callable[..., subprocess.CompletedProcess[str]] = run_owned,
        request_timeout_s: int = 30,
    ) -> None:
        self.kubectl = kubectl
        self.kubeconfig = kubeconfig
        self.request_timeout_s = request_timeout_s
        self.base = [kubectl, f"--kubeconfig={kubeconfig}", f"--request-timeout={request_timeout_s}s"]
        self.runner = runner
        self.timeout = request_timeout_s + 15

    def _run(
        self,
        args: list[str],
        stdin: str | None = None,
        timeout_s: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        if timeout_s is None:
            base = self.base
            eff_timeout: float = float(self.timeout)
        else:
            eff_timeout = min(float(self.timeout), max(float(timeout_s), 0.001))
            req_timeout = max(1, int(min(self.request_timeout_s, eff_timeout)))
            base = [self.kubectl, f"--kubeconfig={self.kubeconfig}", f"--request-timeout={req_timeout}s"]
        return self.runner(
            base + args,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=eff_timeout,
            check=False,
        )

    def _raise(self, what: str, proc: subprocess.CompletedProcess[str]) -> None:
        code, reason = classify_kubectl_error(proc.stderr)
        raise ApiError(code, reason, f"{what}: {proc.stderr.strip()[-600:]}")

    def get(self, path: str, *, timeout_s: float | None = None) -> tuple[int, Any]:
        proc = self._run(["get", "--raw", path], timeout_s=timeout_s)
        if proc.returncode == 0:
            return 200, json.loads(proc.stdout or "null")
        code, _ = classify_kubectl_error(proc.stderr)
        if code == 404:
            return 404, None
        self._raise(f"GET {path}", proc)
        return 500, None  # unreachable

    def create(self, obj: dict[str, Any], *, timeout_s: float | None = None) -> dict[str, Any]:
        proc = self._run(["create", "-f", "-", "-o", "json"], stdin=json.dumps(obj), timeout_s=timeout_s)
        if proc.returncode != 0:
            meta = obj.get("metadata") or {}
            self._raise(f"create {obj.get('kind')}/{meta.get('name')}", proc)
        return json.loads(proc.stdout)

    def delete(self, path: str, uid: str, *, timeout_s: float | None = None) -> int:
        """DELETE with a uid precondition: 200 deleted, 404 gone, 409 not ours."""
        body = {
            "kind": "DeleteOptions",
            "apiVersion": "v1",
            "propagationPolicy": "Background",
            "preconditions": {"uid": uid},
        }
        proc = self._run(["delete", "--raw", path, "-f", "-"], stdin=json.dumps(body), timeout_s=timeout_s)
        if proc.returncode == 0:
            return 200
        code, _ = classify_kubectl_error(proc.stderr)
        if code in (404, 409):
            return code
        self._raise(f"DELETE {path}", proc)
        return 500  # unreachable

    def patch_merge(self, kind: str, name: str, namespace: str, patch: dict[str, Any]) -> dict[str, Any]:
        """Merge patch; callers put `metadata.uid` + `metadata.resourceVersion`
        in the patch so it only ever applies to the exact object they own."""
        resource = KINDS[kind][1]
        proc = self._run(
            ["patch", resource, name, "-n", namespace, "--type", "merge", "-p", json.dumps(patch), "-o", "json"]
        )
        if proc.returncode != 0:
            self._raise(f"patch {kind}/{name}", proc)
        return json.loads(proc.stdout or "null")

    def logs(self, namespace: str, pod: str, container: str) -> str:
        proc = self._run(["logs", "-n", namespace, pod, "-c", container])
        if proc.returncode != 0:
            self._raise(f"logs {namespace}/{pod}", proc)
        return proc.stdout


# ---------------------------------------------------------------------------
# Manifests (upstream chart 0.2.47 templates rendered for one isolated run)
# ---------------------------------------------------------------------------

SEAWEEDFS_PORTS = {
    "master": (9333, 19333),
    "volume": (8080, 18080),
    "filer": (8888, 18888),
}


def _meta(name: str, token: str, namespace: str | None = None, extra: dict[str, str] | None = None) -> dict[str, Any]:
    labels = dict(extra or {})
    labels.update(owned_labels(token))
    meta: dict[str, Any] = {"name": name, "labels": labels}
    if namespace:
        meta["namespace"] = namespace
    return meta


def build_namespace(names: RunNames) -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": _meta(names.namespace, names.token)}


def build_backend_services(names: RunNames) -> list[dict[str, Any]]:
    out = []
    for comp, (http, grpc) in SEAWEEDFS_PORTS.items():
        app = f"{names.release}-{comp}"
        out.append(
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": _meta(app, names.token, names.namespace, {"app": app}),
                "spec": {
                    "selector": {"app": app},
                    "ports": [
                        {"name": "http", "port": http, "targetPort": http, "protocol": "TCP"},
                        {"name": "grpc", "port": grpc, "targetPort": grpc, "protocol": "TCP"},
                    ],
                },
            }
        )
    return out


def seaweedfs_args(component: str, master_addr: str) -> list[str]:
    """`weed` argv per component; peers advertise their pod IP (no DNS needed)."""
    http, _ = SEAWEEDFS_PORTS[component]
    common = ["-ip=$(POD_IP)", "-ip.bind=0.0.0.0", f"-port={http}"]
    if component == "master":
        return ["master", *common, "-mdir=/data", "-peers=none", "-volumeSizeLimitMB=64", "-defaultReplication=000"]
    if component == "volume":
        return ["volume", *common, "-dir=/data", "-max=16", f"-master={master_addr}"]
    if component == "filer":
        return ["filer", *common, f"-master={master_addr}", "-defaultStoreDir=/data"]
    raise VerificationError(f"unknown SeaweedFS component {component!r}")


def build_backend_deployments(names: RunNames, versions: dict[str, Any], master_ip: str) -> list[dict[str, Any]]:
    master_addr = f"{master_ip}:{SEAWEEDFS_PORTS['master'][0]}"
    out = []
    for comp, (http, grpc) in SEAWEEDFS_PORTS.items():
        app = f"{names.release}-{comp}"
        out.append(
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": _meta(app, names.token, names.namespace, {"app": app}),
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": app}},
                    "template": {
                        "metadata": {"labels": {"app": app, **owned_labels(names.token)}},
                        "spec": {
                            "containers": [
                                {
                                    "name": comp,
                                    "image": image_ref(versions, "seaweedfs"),
                                    "imagePullPolicy": "IfNotPresent",
                                    "command": ["/usr/bin/weed"],
                                    "args": seaweedfs_args(comp, master_addr),
                                    "env": [
                                        {"name": "POD_IP", "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}}
                                    ],
                                    "ports": [
                                        {"name": "http", "containerPort": http},
                                        {"name": "grpc", "containerPort": grpc},
                                    ],
                                    "readinessProbe": {
                                        "tcpSocket": {"port": http},
                                        "periodSeconds": 3,
                                    },
                                    "volumeMounts": [{"name": "data", "mountPath": "/data"}],
                                }
                            ],
                            "volumes": [{"name": "data", "emptyDir": {}}],
                        },
                    },
                },
            }
        )
    return out


def _rule(groups: list[str], resources: list[str], verbs: list[str]) -> dict[str, Any]:
    return {"apiGroups": groups, "resources": resources, "verbs": verbs}


def chart_cluster_roles() -> dict[str, list[dict[str, Any]]]:
    """ClusterRole rules from chart 0.2.47 templates/rbac.yaml (snapshotter disabled)."""
    return {
        "provisioner": [
            _rule([""], ["secrets"], ["get", "list"]),
            _rule([""], ["persistentvolumes"], ["get", "list", "watch", "create", "delete"]),
            _rule([""], ["persistentvolumeclaims"], ["get", "list", "watch", "update"]),
            _rule([""], ["persistentvolumeclaims/status"], ["get", "list", "watch", "update", "patch"]),
            _rule(["storage.k8s.io"], ["storageclasses"], ["get", "list", "watch"]),
            _rule([""], ["events"], ["list", "watch", "create", "update", "patch"]),
            _rule(["snapshot.storage.k8s.io"], ["volumesnapshots"], ["get", "list"]),
            _rule(["snapshot.storage.k8s.io"], ["volumesnapshotcontents"], ["get", "list"]),
            _rule([""], ["pods"], ["get", "list", "watch"]),
        ],
        "attacher": [
            _rule([""], ["persistentvolumes"], ["get", "list", "watch", "update", "patch"]),
            _rule([""], ["nodes"], ["get", "list", "watch"]),
            _rule(["csi.storage.k8s.io"], ["csinodeinfos"], ["get", "list", "watch"]),
            _rule(["storage.k8s.io"], ["volumeattachments", "volumeattachments/status"], ["get", "list", "watch", "update", "patch"]),
        ],
        "driver-registrar-controller": [
            _rule(["csi.storage.k8s.io"], ["csidrivers"], ["create", "delete"]),
            _rule(["storage.k8s.io"], ["csinodes"], ["get", "list", "watch"]),
        ],
        "driver-registrar-node": [
            _rule([""], ["events"], ["get", "list", "watch", "create", "update", "patch"]),
            _rule(["apiextensions.k8s.io"], ["customresourcedefinitions"], ["create", "list", "watch", "delete"]),
            _rule([""], ["nodes"], ["get", "list", "watch"]),
            _rule([""], ["persistentvolumes"], ["get", "list", "watch"]),
        ],
        "resizer": [
            _rule(["storage.k8s.io"], ["volumeattributesclasses"], ["get", "list", "watch"]),
        ],
    }


# role suffix -> service account suffix
ROLE_SUBJECTS = {
    "provisioner": "controller-sa",
    "attacher": "controller-sa",
    "driver-registrar-controller": "controller-sa",
    "driver-registrar-node": "node-sa",
    "resizer": "controller-sa",
}


def build_rbac(names: RunNames) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Returns (cluster-scoped objects, namespaced objects)."""
    rel, ns, tok = names.release, names.namespace, names.token
    cluster: list[dict[str, Any]] = []
    for role, rules in chart_cluster_roles().items():
        cluster.append(
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": _meta(f"{rel}-{role}-role", tok),
                "rules": rules,
            }
        )
        cluster.append(
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRoleBinding",
                "metadata": _meta(f"{rel}-{role}-binding", tok),
                "subjects": [{"kind": "ServiceAccount", "name": f"{rel}-{ROLE_SUBJECTS[role]}", "namespace": ns}],
                "roleRef": {"kind": "ClusterRole", "name": f"{rel}-{role}-role", "apiGroup": "rbac.authorization.k8s.io"},
            }
        )
    namespaced: list[dict[str, Any]] = [
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": _meta(f"{rel}-controller-sa", tok, ns)},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": _meta(f"{rel}-node-sa", tok, ns)},
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": _meta(f"{rel}-leader-election-controller-role", tok, ns),
            "rules": [_rule(["coordination.k8s.io"], ["leases"], ["get", "watch", "list", "delete", "update", "create"])],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": _meta(f"{rel}-leader-election-controller-binding", tok, ns),
            "subjects": [{"kind": "ServiceAccount", "name": f"{rel}-controller-sa", "namespace": ns}],
            "roleRef": {"kind": "Role", "name": f"{rel}-leader-election-controller-role", "apiGroup": "rbac.authorization.k8s.io"},
        },
    ]
    return cluster, namespaced


def build_csidriver(names: RunNames) -> dict[str, Any]:
    return {
        "apiVersion": "storage.k8s.io/v1",
        "kind": "CSIDriver",
        "metadata": _meta(DRIVER_NAME, names.token),
        "spec": {"attachRequired": True, "podInfoOnMount": True, "fsGroupPolicy": "File"},
    }


def build_storage_class(names: RunNames) -> dict[str, Any]:
    return {
        "apiVersion": "storage.k8s.io/v1",
        "kind": "StorageClass",
        "metadata": _meta(names.storage_class, names.token),
        "provisioner": DRIVER_NAME,
        "reclaimPolicy": "Delete",
        "allowVolumeExpansion": True,
        "volumeBindingMode": "Immediate",
    }


def _probe(path: str, port: int) -> dict[str, Any]:
    return {"httpGet": {"path": path, "port": port}, "initialDelaySeconds": 10, "timeoutSeconds": 3, "periodSeconds": 60}


PRIVILEGED = {"privileged": True, "capabilities": {"add": ["SYS_ADMIN"]}, "allowPrivilegeEscalation": True}
MOUNT_ENDPOINT = "unix:///var/lib/seaweedfs-mount/seaweedfs-mount.sock"
MOUNT_SOCKET_DIR = "/var/lib/seaweedfs-mount"


@dataclasses.dataclass(frozen=True)
class KubeletLayout:
    """Host paths the node plugin must share with the kubelet it registers with.

    `csi_dir` is RustKube's CSI stage/publish root (`<kubelet-root>/csi`,
    rustkube-server-single csi.rs), shared Bidirectional so the FUSE mounts
    the plugin makes there propagate back to the kubelet."""

    kubelet_root: str
    registration_dir: str
    plugins_dir: str
    pods_dir: str
    csi_dir: str | None
    mount_socket_host_dir: str


def canonical_abs_path(path: str, what: str = "path", *, allow_root: bool = False) -> str:
    """Return a single-slash canonical absolute path matching Linux /proc/self/mountinfo.

    Rejects relative paths, repeated slashes `//` (including POSIX leading `//`,
    which `os.path.normpath` preserves), `.` / `..` segments, and `/` unless
    `allow_root=True`."""
    raw = str(path or "")
    check(raw.startswith("/"), f"{what} must be an absolute path (got {path!r})")
    check("//" not in raw, f"{what} must not contain repeated slashes '//' (got {path!r})")
    stripped = raw.rstrip("/") or "/"
    if not allow_root:
        check(stripped != "/", f"{what} must be a non-root absolute path (got {path!r})")
    parts = [p for p in stripped.split("/") if p]
    check(all(p not in (".", "..") for p in parts), f"refusing unsafe {what} containing '.' or '..' (got {path!r})")
    norm = os.path.normpath(stripped)
    check(
        norm == stripped and not norm.startswith("//") and "//" not in norm,
        f"{what} must be a canonical single-slash path (got {path!r})",
    )
    return norm


def kubelet_layout(
    kubelet_root: str, *, rustkube_csi_root: bool, mount_socket_host_dir: str = MOUNT_SOCKET_DIR
) -> KubeletLayout:
    root = canonical_abs_path(kubelet_root, "kubelet root")
    ms_dir = canonical_abs_path(mount_socket_host_dir, "mount socket dir")
    return KubeletLayout(
        kubelet_root=root,
        registration_dir=f"{root}/plugins_registry",
        plugins_dir=f"{root}/plugins",
        pods_dir=f"{root}/pods",
        csi_dir=f"{root}/csi" if rustkube_csi_root else None,
        mount_socket_host_dir=ms_dir,
    )


def layout_socket_paths(layout: KubeletLayout, runtime_socket: str | None = None) -> dict[str, str]:
    paths = {
        "driver_csi_socket": f"{layout.plugins_dir}/{DRIVER_NAME}/csi.sock",
        "registration_socket": f"{layout.registration_dir}/{DRIVER_NAME}-reg.sock",
        "mount_socket": f"{layout.mount_socket_host_dir}/seaweedfs-mount.sock",
    }
    if runtime_socket:
        paths["runtime_socket"] = runtime_socket
    return paths


def validate_socket_paths(layout: KubeletLayout, runtime_socket: str | None = None) -> dict[str, str]:
    """Validate every AF_UNIX socket path fits Linux's 108-byte sun_path (<= 107 bytes + NUL)."""
    paths = layout_socket_paths(layout, runtime_socket)
    for label, sock in paths.items():
        n = len(os.fsencode(sock))
        if n > UNIX_PATH_MAX:
            raise UsageError(
                f"{label} {sock!r} is {n} bytes > Linux AF_UNIX limit {UNIX_PATH_MAX}; "
                "use a shorter --work-dir / --kubelet-root-dir"
            )
    return paths


def node_local_layout(run_dir: str) -> KubeletLayout:
    """rustkube-server-single puts its kubelet root at `<data-dir>/kubelet`
    (server.rs build_kubelet_config) and watches `<kubelet-root>/plugins_registry`
    (csi.rs plugins_registry_dir); nothing here may point at /var/lib/kubelet."""
    data = f"{canonical_abs_path(run_dir, 'run dir')}/data"
    return kubelet_layout(
        f"{data}/kubelet", rustkube_csi_root=True, mount_socket_host_dir=f"{data}/seaweedfs-mount"
    )


def build_csi_workloads(
    names: RunNames, versions: dict[str, Any], filer_addr: str, layout: KubeletLayout
) -> list[dict[str, Any]]:
    """Controller Deployment, node DaemonSet and mount DaemonSet (chart 0.2.47)."""
    rel, ns, tok = names.release, names.namespace, names.token
    plugins_dir = layout.plugins_dir
    pods_dir = layout.pods_dir
    registration_dir = layout.registration_dir
    extra_mounts: list[dict[str, Any]] = []
    extra_volumes: list[dict[str, Any]] = []
    if layout.csi_dir:
        extra_mounts.append({"name": "csi-target-dir", "mountPath": layout.csi_dir, "mountPropagation": "Bidirectional"})
        extra_volumes.append({"name": "csi-target-dir", "hostPath": {"path": layout.csi_dir, "type": "DirectoryOrCreate"}})
    mount_socket_volume = {
        "name": "mount-socket-dir",
        "hostPath": {"path": layout.mount_socket_host_dir, "type": "DirectoryOrCreate"},
    }
    sock_dir = "/var/lib/csi/sockets/pluginproxy/"
    sock = "/var/lib/csi/sockets/pluginproxy/csi.sock"

    def sidecar(name: str, key: str, port: int, extra_args: list[str]) -> dict[str, Any]:
        return {
            "name": name,
            "image": image_ref(versions, key),
            "imagePullPolicy": "IfNotPresent",
            "args": ["--csi-address=$(ADDRESS)", *extra_args, f"--http-endpoint=:{port}"],
            "env": [{"name": "ADDRESS", "value": sock}],
            "ports": [{"containerPort": port}],
            "livenessProbe": _probe("/healthz/leader-election", port),
            "volumeMounts": [{"name": "socket-dir", "mountPath": sock_dir}],
        }

    le = ["--leader-election", f"--leader-election-namespace={ns}"]
    controller_app = f"{rel}-controller"
    controller = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": _meta(controller_app, tok, ns),
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": controller_app}},
            "template": {
                "metadata": {"labels": {"app": controller_app, **owned_labels(tok)}},
                "spec": {
                    "priorityClassName": "system-cluster-critical",
                    "serviceAccountName": f"{rel}-controller-sa",
                    "affinity": {
                        "podAntiAffinity": {
                            "requiredDuringSchedulingIgnoredDuringExecution": [
                                {
                                    "labelSelector": {
                                        "matchExpressions": [{"key": "app", "operator": "In", "values": [controller_app]}]
                                    },
                                    "topologyKey": "kubernetes.io/hostname",
                                }
                            ]
                        }
                    },
                    "containers": [
                        {
                            "name": "seaweedfs-csi-plugin",
                            "image": image_ref(versions, "csi_plugin"),
                            "imagePullPolicy": "IfNotPresent",
                            "args": [
                                "--endpoint=$(CSI_ENDPOINT)",
                                "--filer=$(SEAWEEDFS_FILER)",
                                "--driverName=$(DRIVER_NAME)",
                                "--components=controller",
                                "--attacher=true",
                            ],
                            "env": [
                                {"name": "CSI_ENDPOINT", "value": f"unix://{sock}"},
                                {"name": "SEAWEEDFS_FILER", "value": filer_addr},
                                {"name": "DRIVER_NAME", "value": DRIVER_NAME},
                            ],
                            "ports": [{"containerPort": 9808, "name": "healthz"}],
                            "volumeMounts": [{"name": "socket-dir", "mountPath": sock_dir}],
                        },
                        sidecar("csi-provisioner", "csi_provisioner", 9809, le),
                        sidecar("csi-resizer", "csi_resizer", 9810, le),
                        sidecar("csi-attacher", "csi_attacher", 9811, le),
                        {
                            "name": "csi-liveness-probe",
                            "image": image_ref(versions, "csi_livenessprobe"),
                            "imagePullPolicy": "IfNotPresent",
                            "args": ["--csi-address=$(ADDRESS)", "--http-endpoint=:9808"],
                            "env": [{"name": "ADDRESS", "value": sock}],
                            "volumeMounts": [{"name": "socket-dir", "mountPath": sock_dir}],
                            "livenessProbe": _probe("/healthz", 9808),
                        },
                    ],
                    "volumes": [{"name": "socket-dir", "emptyDir": {}}],
                },
            },
        },
    }

    node_app = f"{rel}-node"
    node = {
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": _meta(node_app, tok, ns),
        "spec": {
            "selector": {"matchLabels": {"app": node_app}},
            "updateStrategy": {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": "25%"}},
            "template": {
                "metadata": {"labels": {"app": node_app, **owned_labels(tok)}},
                "spec": {
                    "priorityClassName": "system-node-critical",
                    "serviceAccountName": f"{rel}-node-sa",
                    "hostPID": True,
                    "containers": [
                        {
                            "name": "csi-seaweedfs-plugin",
                            "securityContext": PRIVILEGED,
                            "image": image_ref(versions, "csi_plugin"),
                            "imagePullPolicy": "IfNotPresent",
                            "args": [
                                "--endpoint=$(CSI_ENDPOINT)",
                                "--filer=$(SEAWEEDFS_FILER)",
                                "--nodeid=$(NODE_ID)",
                                "--driverName=$(DRIVER_NAME)",
                                "--mountEndpoint=$(MOUNT_ENDPOINT)",
                                "--cacheDir=/var/cache/seaweedfs",
                                "--components=node",
                            ],
                            "env": [
                                {"name": "CSI_ENDPOINT", "value": "unix:///csi/csi.sock"},
                                {"name": "SEAWEEDFS_FILER", "value": filer_addr},
                                {"name": "NODE_ID", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}},
                                {"name": "DRIVER_NAME", "value": DRIVER_NAME},
                                {"name": "MOUNT_ENDPOINT", "value": MOUNT_ENDPOINT},
                            ],
                            "volumeMounts": [
                                {"name": "plugin-dir", "mountPath": "/csi"},
                                {"name": "plugins-dir", "mountPath": plugins_dir, "mountPropagation": "Bidirectional"},
                                {"name": "pods-mount-dir", "mountPath": pods_dir, "mountPropagation": "Bidirectional"},
                                {"name": "device-dir", "mountPath": "/dev"},
                                {"name": "cache", "mountPath": "/var/cache/seaweedfs"},
                                {"name": "mount-socket-dir", "mountPath": MOUNT_SOCKET_DIR},
                                *extra_mounts,
                            ],
                        },
                        {
                            "name": "driver-registrar",
                            "image": image_ref(versions, "csi_node_driver_registrar"),
                            "imagePullPolicy": "IfNotPresent",
                            "args": [
                                "--csi-address=$(ADDRESS)",
                                "--kubelet-registration-path=$(DRIVER_REG_SOCK_PATH)",
                                "--http-endpoint=:9809",
                            ],
                            "env": [
                                {"name": "ADDRESS", "value": "/csi/csi.sock"},
                                {"name": "DRIVER_REG_SOCK_PATH", "value": f"{plugins_dir}/{DRIVER_NAME}/csi.sock"},
                                {"name": "KUBE_NODE_NAME", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}},
                            ],
                            "ports": [{"containerPort": 9809}],
                            "livenessProbe": _probe("/healthz", 9809),
                            "volumeMounts": [
                                {"name": "plugin-dir", "mountPath": "/csi/"},
                                {"name": "registration-dir", "mountPath": "/registration/"},
                            ],
                        },
                        {
                            "name": "csi-liveness-probe",
                            "image": image_ref(versions, "csi_livenessprobe"),
                            "imagePullPolicy": "IfNotPresent",
                            "args": ["--csi-address=$(ADDRESS)", "--http-endpoint=:9808"],
                            "env": [{"name": "ADDRESS", "value": "/csi/csi.sock"}],
                            "ports": [{"containerPort": 9808}],
                            "volumeMounts": [{"name": "plugin-dir", "mountPath": "/csi"}],
                            "livenessProbe": _probe("/healthz", 9808),
                        },
                    ],
                    "volumes": [
                        {"name": "registration-dir", "hostPath": {"path": registration_dir, "type": "DirectoryOrCreate"}},
                        {"name": "plugin-dir", "hostPath": {"path": f"{plugins_dir}/{DRIVER_NAME}", "type": "DirectoryOrCreate"}},
                        {"name": "plugins-dir", "hostPath": {"path": plugins_dir, "type": "Directory"}},
                        {"name": "pods-mount-dir", "hostPath": {"path": pods_dir, "type": "Directory"}},
                        {"name": "device-dir", "hostPath": {"path": "/dev"}},
                        {"name": "cache", "emptyDir": {}},
                        dict(mount_socket_volume),
                        *extra_volumes,
                    ],
                },
            },
        },
    }

    mount_app = f"{rel}-mount"
    mount = {
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": _meta(mount_app, tok, ns),
        "spec": {
            "selector": {"matchLabels": {"app": mount_app}},
            "updateStrategy": {"type": "OnDelete"},
            "template": {
                "metadata": {"labels": {"app": mount_app, **owned_labels(tok)}},
                "spec": {
                    "priorityClassName": "system-node-critical",
                    "serviceAccountName": f"{rel}-node-sa",
                    "containers": [
                        {
                            "name": "seaweedfs-mount",
                            "securityContext": PRIVILEGED,
                            "image": image_ref(versions, "mount_service"),
                            "imagePullPolicy": "IfNotPresent",
                            "args": ["--endpoint=$(MOUNT_ENDPOINT)"],
                            "env": [{"name": "MOUNT_ENDPOINT", "value": MOUNT_ENDPOINT}],
                            "volumeMounts": [
                                {"name": "plugins-dir", "mountPath": plugins_dir, "mountPropagation": "Bidirectional"},
                                {"name": "pods-mount-dir", "mountPath": pods_dir, "mountPropagation": "Bidirectional"},
                                {"name": "device-dir", "mountPath": "/dev"},
                                {"name": "cache", "mountPath": "/var/cache/seaweedfs"},
                                {"name": "mount-socket-dir", "mountPath": MOUNT_SOCKET_DIR},
                                *extra_mounts,
                            ],
                        }
                    ],
                    "volumes": [
                        {"name": "plugins-dir", "hostPath": {"path": plugins_dir, "type": "Directory"}},
                        {"name": "pods-mount-dir", "hostPath": {"path": pods_dir, "type": "Directory"}},
                        {"name": "device-dir", "hostPath": {"path": "/dev"}},
                        {"name": "cache", "emptyDir": {}},
                        dict(mount_socket_volume),
                        *extra_volumes,
                    ],
                },
            },
        },
    }
    return [controller, node, mount]


def build_pvc(names: RunNames, size: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": _meta(names.pvc, names.token, names.namespace),
        "spec": {
            "accessModes": ["ReadWriteOnce"],
            "storageClassName": names.storage_class,
            "resources": {"requests": {"storage": size}},
        },
    }


def build_payload_configmap(names: RunNames, payload: bytes) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": _meta(names.payload_cm, names.token, names.namespace),
        "binaryData": {PAYLOAD_FILE: base64.b64encode(payload).decode("ascii")},
    }


REPORT_SNIPPET = (
    'echo "RK_SWFS_SHA256=$(sha256sum /data/{f} | cut -d" " -f1)"; '
    'echo "RK_SWFS_SIZE=$(wc -c < /data/{f} | tr -d " ")"; '
    # The pod's own view of what backs /data (field 5 = mount point).
    "awk '$5 == \"/data\" {{ print \"RK_SWFS_MOUNTINFO=\" $0 }}' /proc/self/mountinfo"
).format(f=PAYLOAD_FILE)

# Stay Running (holding the CSI publish) until the harness deletes the Pod,
# so attach/publish evidence is observed before and unpublish after.
HOLD_SNIPPET = f'echo "{READY_MARKER}"; sleep 3600 & wait $!'


def build_payload_pod(names: RunNames, versions: dict[str, Any], role: str) -> dict[str, Any]:
    """Writer copies the ConfigMap payload onto the PVC; reader only sees the PVC."""
    check(role in ("writer", "reader"), f"unknown payload pod role {role!r}")
    name = names.writer if role == "writer" else names.reader
    mounts = [{"name": "data", "mountPath": "/data"}]
    volumes: list[dict[str, Any]] = [{"name": "data", "persistentVolumeClaim": {"claimName": names.pvc}}]
    prologue = "set -eu; trap 'exit 0' TERM"
    if role == "writer":
        script = f"{prologue}; cp /payload/{PAYLOAD_FILE} /data/{PAYLOAD_FILE}; sync; {REPORT_SNIPPET}; {HOLD_SNIPPET}"
        mounts.append({"name": "payload", "mountPath": "/payload", "readOnly": True})
        volumes.append({"name": "payload", "configMap": {"name": names.payload_cm}})
    else:
        script = f"{prologue}; test -f /data/{PAYLOAD_FILE}; {REPORT_SNIPPET}; {HOLD_SNIPPET}"
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": _meta(name, names.token, names.namespace, {"rustkube.io/payload-role": role}),
        "spec": {
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 5,
            "containers": [
                {
                    "name": role,
                    "image": image_ref(versions, "busybox"),
                    "imagePullPolicy": "IfNotPresent",
                    "command": ["/bin/sh", "-c", script],
                    "volumeMounts": mounts,
                }
            ],
            "volumes": volumes,
        },
    }


FILER_PROBE_CONTAINER = "filer-probe"
FILER_PROBE_SCRIPT = (
    'set -u; umask 077; '
    'd=$(mktemp -d "${TMPDIR:-/tmp}/rk-swfs-probe.XXXXXX") || exit 1; '
    'trap \'rm -rf "$d"\' EXIT INT TERM; '
    'i=0; '
    'for u in $RK_SWFS_FILER_URLS; do '
    'rm -f "$d/b" "$d/h"; '
    'wget -S -q -T 10 -O "$d/b" "$u" 2>"$d/h"; rc=$?; '
    'code=$(grep -o \'HTTP/[0-9.]* [0-9][0-9][0-9]\' "$d/h" | tail -n 1 | cut -d\' \' -f2); '
    'echo "RK_SWFS_FILER_$i=${code:-none} $rc"; '
    'if [ "$rc" = 0 ]; then '
    'echo "RK_SWFS_FILER_SHA256_$i=$(sha256sum "$d/b" | cut -d" " -f1)"; '
    'echo "RK_SWFS_FILER_SIZE_$i=$(wc -c < "$d/b" | tr -d " ")"; '
    'fi; i=$((i+1)); done; '
    'echo "RK_SWFS_FILER_DONE=$i"'
)

FILER_WRITE_CONTAINER = "filer-write"
FILER_WRITE_SCRIPT = (
    'set -u; umask 077; '
    'd=$(mktemp -d "${TMPDIR:-/tmp}/rk-swfs-write.XXXXXX") || exit 1; '
    'trap \'rm -rf "$d"\' EXIT INT TERM; '
    'host=${RK_SWFS_FILER_ADDR%:*}; port=${RK_SWFS_FILER_ADDR##*:}; '
    'printf \'%s\' "$RK_SWFS_FILER_DATA" > "$d/body"; '
    'len=$(wc -c < "$d/body" | tr -d " "); '
    '{ printf \'PUT %s HTTP/1.0\\r\\nHost: %s\\r\\nContent-Type: application/octet-stream\\r\\n'
    'Content-Length: %s\\r\\nConnection: close\\r\\n\\r\\n\' "$RK_SWFS_FILER_PATH" "$RK_SWFS_FILER_ADDR" "$len"; '
    'cat "$d/body"; } | nc "$host" "$port" > "$d/resp" 2>"$d/err"; rc=$?; '
    'code=$(grep -o \'HTTP/[0-9.]* [0-9][0-9][0-9]\' "$d/resp" | head -n 1 | cut -d\' \' -f2); '
    'echo "RK_SWFS_FILER_0=${code:-none} $rc"; '
    'echo "RK_SWFS_FILER_DONE=1"'
)


def filer_url(filer_addr: str, path: str) -> str:
    check(FILER_PATH_RE.match(path) is not None and ".." not in path.split("/"), f"unsafe filer path {path!r}")
    return f"http://{filer_addr}{path}"


def build_filer_probe_pod(names: RunNames, versions: dict[str, Any], name: str, urls: list[str]) -> dict[str, Any]:
    """Reads the run's own SeaweedFS filer HTTP API, independent of any CSI mount."""
    check(bool(urls) and all(u.startswith("http://") and " " not in u for u in urls), f"bad filer urls {urls}")
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": _meta(name, names.token, names.namespace, {"rustkube.io/payload-role": FILER_PROBE_CONTAINER}),
        "spec": {
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 1,
            "containers": [
                {
                    "name": FILER_PROBE_CONTAINER,
                    "image": image_ref(versions, "busybox"),
                    "imagePullPolicy": "IfNotPresent",
                    "command": ["/bin/sh", "-c", FILER_PROBE_SCRIPT],
                    "env": [{"name": "RK_SWFS_FILER_URLS", "value": " ".join(urls)}],
                }
            ],
        },
    }


def build_filer_write_pod(
    names: RunNames, versions: dict[str, Any], name: str, filer_addr: str, path: str, data: str
) -> dict[str, Any]:
    """Writes an independent sentinel object directly to the run's SeaweedFS filer."""
    check(bool(filer_addr) and ":" in filer_addr and " " not in filer_addr, f"bad filer addr {filer_addr!r}")
    check(FILER_PATH_RE.match(path) is not None and ".." not in path.split("/"), f"unsafe filer path {path!r}")
    check(bool(data) and all(32 <= ord(c) < 127 for c in data), "sentinel data must be non-empty printable ASCII")
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": _meta(name, names.token, names.namespace, {"rustkube.io/payload-role": FILER_WRITE_CONTAINER}),
        "spec": {
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 1,
            "containers": [
                {
                    "name": FILER_WRITE_CONTAINER,
                    "image": image_ref(versions, "busybox"),
                    "imagePullPolicy": "IfNotPresent",
                    "command": ["/bin/sh", "-c", FILER_WRITE_SCRIPT],
                    "env": [
                        {"name": "RK_SWFS_FILER_ADDR", "value": filer_addr},
                        {"name": "RK_SWFS_FILER_PATH", "value": path},
                        {"name": "RK_SWFS_FILER_DATA", "value": data},
                    ],
                }
            ],
        },
    }


# ---------------------------------------------------------------------------
# Pure verdict helpers
# ---------------------------------------------------------------------------


def parse_quantity(q: Any) -> int:
    m = QUANTITY_RE.match(str(q or ""))
    check(m is not None, f"unsupported quantity {q!r}")
    return int(m.group(1)) * QUANTITY_MULT[m.group(2)]


def check_csinode_registration(csinode: Any, driver: str, node_name: str) -> dict[str, Any]:
    """CSINode for `node_name` lists `driver` exactly once with nodeID == node_name."""
    check(isinstance(csinode, dict), f"CSINode {node_name} missing")
    meta = csinode.get("metadata") or {}
    check(meta.get("name") == node_name, f"CSINode name {meta.get('name')!r} != node {node_name!r}")
    drivers = (csinode.get("spec") or {}).get("drivers") or []
    matches = [d for d in drivers if isinstance(d, dict) and d.get("name") == driver]
    check(len(matches) == 1, f"CSINode {node_name} lists {driver!r} {len(matches)} times (want 1)")
    node_id = matches[0].get("nodeID")
    check(isinstance(node_id, str) and node_id != "", f"CSINode {node_name} {driver} has empty nodeID")
    check(node_id == node_name, f"CSINode {node_name} {driver} nodeID {node_id!r} != spec.nodeName")
    return {"node": node_name, "nodeID": node_id}


def csinode_lists_driver(csinode: Any, driver: str) -> bool:
    drivers = ((csinode or {}).get("spec") or {}).get("drivers") or []
    return any(isinstance(d, dict) and d.get("name") == driver for d in drivers)


def _uid_of(obj: Any) -> str:
    return str((((obj or {}).get("metadata") or {}).get("uid")) or "")


def check_pvc_bound(pvc: Any, pv: Any, names: RunNames, pvc_uid: str) -> dict[str, Any]:
    check(isinstance(pvc, dict), "PVC missing")
    check(isinstance(pv, dict), "PV missing")
    pvc_meta = pvc.get("metadata") or {}
    pv_meta = pv.get("metadata") or {}
    pvc_spec = pvc.get("spec") or {}
    pv_spec = pv.get("spec") or {}
    check(bool(pvc_uid) and pvc_meta.get("uid") == pvc_uid, f"PVC uid {pvc_meta.get('uid')!r} != created uid {pvc_uid!r}")
    check((pvc.get("status") or {}).get("phase") == "Bound", "PVC is not Bound")
    check((pv.get("status") or {}).get("phase") == "Bound", "PV is not Bound")
    check(bool(pv_meta.get("uid")), "PV has no uid")
    check(pvc_spec.get("volumeName") == pv_meta.get("name"), "PVC spec.volumeName != PV name")
    ref = pv_spec.get("claimRef") or {}
    check(
        ref.get("namespace") == names.namespace and ref.get("name") == names.pvc and ref.get("uid") == pvc_uid,
        f"PV claimRef {ref} does not point at this run's PVC",
    )
    csi = pv_spec.get("csi") or {}
    check(csi.get("driver") == DRIVER_NAME, f"PV csi.driver {csi.get('driver')!r} != {DRIVER_NAME!r}")
    check(bool(csi.get("volumeHandle")), "PV csi.volumeHandle is empty")
    check(pv_spec.get("storageClassName") == names.storage_class, "PV storageClassName is not this run's StorageClass")
    check(pv_spec.get("persistentVolumeReclaimPolicy") == "Delete", "PV reclaim policy is not Delete")
    check(
        (pv_meta.get("annotations") or {}).get("pv.kubernetes.io/provisioned-by") == DRIVER_NAME,
        "PV was not dynamically provisioned by the SeaweedFS CSI driver",
    )
    return {"pv": pv_meta.get("name"), "pv_uid": pv_meta.get("uid"), "pvc_uid": pvc_uid, "volumeHandle": csi.get("volumeHandle")}


def pv_owned_by_run(pv: Any, names: RunNames, pvc_uid: str) -> bool:
    """A PV this run's PVC (by its creation uid) dynamically provisioned.

    A same-named claim from another run, or a foreign Retain PV left with
    another claimRef.uid, never matches."""
    if not isinstance(pv, dict) or not pvc_uid:
        return False
    spec = pv.get("spec") or {}
    ref = spec.get("claimRef") or {}
    return (
        ref.get("uid") == pvc_uid
        and ref.get("namespace") == names.namespace
        and ref.get("name") == names.pvc
        and spec.get("storageClassName") == names.storage_class
        and (spec.get("csi") or {}).get("driver") == DRIVER_NAME
    )


def backing_filer_dir(pv: Any) -> str:
    """Filer directory backing a SeaweedFS CSI PV: volumeAttributes.path, else
    volumeHandle directly when already rooted (e.g. `/buckets/<id>` in
    seaweedfs-csi-driver v1.4.40+), else `/buckets/<volumeHandle>`."""
    csi = ((pv or {}).get("spec") or {}).get("csi") or {}
    raw_path = (csi.get("volumeAttributes") or {}).get("path")
    if raw_path:
        path = str(raw_path)
    else:
        handle = str(csi.get("volumeHandle") or "")
        path = handle if handle.startswith("/") else f"/buckets/{handle}"
    path = path.rstrip("/")
    check(
        FILER_PATH_RE.match(path) is not None and "//" not in path and ".." not in path.split("/"),
        f"unsafe backing path {path!r}",
    )
    check(path.count("/") >= 2, f"backing path {path!r} is too shallow to be one volume")
    return path


def classify_pod_completion(pod: Any, container: str) -> str:
    """'succeeded' | 'failed' | 'pending'."""
    status = (pod or {}).get("status") or {}
    phase = status.get("phase")
    term = None
    for cs in status.get("containerStatuses") or []:
        if cs.get("name") == container:
            term = (cs.get("state") or {}).get("terminated")
    if phase == "Failed":
        return "failed"
    if term is not None and term.get("exitCode") not in (0, None):
        return "failed"
    if phase == "Succeeded" and term is not None and term.get("exitCode") == 0:
        return "succeeded"
    return "pending"


def classify_holding_pod(pod: Any, container: str) -> str:
    """'running' | 'failed' | 'pending' for a payload Pod that must hold its
    mount until deleted: any termination before deletion is a failure."""
    status = (pod or {}).get("status") or {}
    phase = status.get("phase")
    state: dict[str, Any] = {}
    for cs in status.get("containerStatuses") or []:
        if cs.get("name") == container:
            state = cs.get("state") or {}
    if phase in ("Failed", "Succeeded") or "terminated" in state:
        return "failed"
    if phase == "Running" and "running" in state:
        return "running"
    return "pending"


def parse_payload_report(log_text: str) -> dict[str, Any]:
    found: dict[str, list[str]] = {"SHA256": [], "SIZE": []}
    for m in PAYLOAD_LINE_RE.finditer(log_text or ""):
        found[m.group(1)].append(m.group(2))
    check(len(found["SHA256"]) == 1, f"pod log must report exactly one RK_SWFS_SHA256 line (got {found['SHA256']})")
    check(len(found["SIZE"]) == 1, f"pod log must report exactly one RK_SWFS_SIZE line (got {found['SIZE']})")
    sha = found["SHA256"][0]
    check(SHA256_HEX_RE.match(sha) is not None, f"reported SHA-256 {sha!r} is not 64 lowercase hex")
    check(found["SIZE"][0].isdigit(), f"reported size {found['SIZE'][0]!r} is not an integer")
    return {"sha256": sha, "size": int(found["SIZE"][0])}


def verify_payload(expected_sha256: str, expected_size: int, log_text: str, role: str) -> dict[str, Any]:
    got = parse_payload_report(log_text)
    if got["sha256"] != expected_sha256:
        raise VerificationError(
            f"{role} payload SHA-256 mismatch: got {got['sha256']}, want {expected_sha256}"
        )
    if got["size"] != expected_size:
        raise VerificationError(f"{role} payload size mismatch: got {got['size']}, want {expected_size}")
    return {"sha256": got["sha256"], "size": got["size"]}


# --- mountinfo ---------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class MountEntry:
    mount_point: bytes
    fstype: bytes
    source: bytes


def _unescape_mountinfo(field: bytes) -> bytes:
    """Undo the kernel's `\\ooo` escaping (space, tab, newline, backslash)."""
    out = bytearray()
    i = 0
    while i < len(field):
        b = field[i]
        if b == 0x5C:  # backslash
            esc = field[i + 1 : i + 4]
            check(
                len(esc) == 3 and all(0x30 <= c <= 0x37 for c in esc) and int(esc, 8) <= 0xFF,
                f"malformed mountinfo escape in {field!r}",
            )
            out.append(int(esc, 8))
            i += 4
        else:
            out.append(b)
            i += 1
    return bytes(out)


def parse_mountinfo(raw: bytes) -> list[MountEntry]:
    """Strict `/proc/<pid>/mountinfo` parser over raw bytes.

    Records are LF-delimited, fields single-ASCII-space-delimited:
    `id parent maj:min root mount-point opts [optional...] - fstype source super`.
    Any malformed record fails closed (VerificationError), never skipped."""
    check(isinstance(raw, (bytes, bytearray)), "mountinfo must be read as bytes")
    lines = bytes(raw).split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    entries: list[MountEntry] = []
    for n, line in enumerate(lines, 1):
        fields = line.split(b" ")
        check(len(fields) >= 10 and b"" not in fields, f"malformed mountinfo record {n}: {line[:200]!r}")
        try:
            sep = fields.index(b"-", 6)
        except ValueError:
            raise VerificationError(f"mountinfo record {n} has no ' - ' separator: {line[:200]!r}") from None
        tail = fields[sep + 1 :]
        check(len(tail) == 3, f"mountinfo record {n} has {len(tail)} fields after '-' (want 3)")
        check(fields[0].isdigit() and fields[1].isdigit(), f"mountinfo record {n} has non-numeric ids")
        check(re.fullmatch(rb"[0-9]+:[0-9]+", fields[2]) is not None, f"mountinfo record {n} bad maj:min")
        mount_point = _unescape_mountinfo(fields[4])
        check(mount_point.startswith(b"/"), f"mountinfo record {n} mount point is not absolute")
        entries.append(MountEntry(mount_point, _unescape_mountinfo(tail[0]), _unescape_mountinfo(tail[1])))
    return entries


def mounts_beneath(entries: list[MountEntry], root: bytes) -> list[bytes]:
    check(
        isinstance(root, (bytes, bytearray)) and root.startswith(b"/") and not root.startswith(b"//") and b"//" not in root,
        f"refusing mount scan of non-canonical {root!r}",
    )
    root = bytes(root).rstrip(b"/")
    check(root.startswith(b"/") and root != b"", f"refusing mount scan of {root!r}")
    return [e.mount_point for e in entries if e.mount_point == root or e.mount_point.startswith(root + b"/")]


def check_pod_csi_mount(log_text: str, role: str) -> dict[str, Any]:
    """The Pod's own mountinfo must show /data backed by the SeaweedFS FUSE mount."""
    lines = MOUNTINFO_LINE_RE.findall(log_text or "")
    check(len(lines) == 1, f"{role} pod must report exactly one /data mountinfo record (got {len(lines)})")
    entries = parse_mountinfo(lines[0].rstrip("\r").encode("utf-8", "surrogateescape") + b"\n")
    e = entries[0]
    check(e.mount_point == b"/data", f"{role} mountinfo record is for {e.mount_point!r}, not /data")
    check(
        e.fstype == CSI_FUSE_FSTYPE,
        f"{role} /data is {e.fstype.decode(errors='replace')!r}, not {CSI_FUSE_FSTYPE.decode()!r}: "
        "not backed by the SeaweedFS CSI mount",
    )
    check(e.source != b"", f"{role} /data mount has an empty source")
    return {"fstype": e.fstype.decode(), "source": e.source.decode(errors="replace")}


def host_pod_csi_mounts(entries: list[MountEntry], pod_uid: str) -> list[str]:
    """Host SeaweedFS FUSE mounts published for one Pod (path contains its uid)."""
    check(bool(pod_uid) and "/" not in pod_uid, f"bad pod uid {pod_uid!r}")
    needle = f"/{pod_uid}/".encode()
    return [
        e.mount_point.decode(errors="replace")
        for e in entries
        if e.fstype == CSI_FUSE_FSTYPE and needle in e.mount_point + b"/"
    ]


# --- filer probe ---------------------------------------------------------------


def parse_filer_probe(log_text: str, n_urls: int) -> list[dict[str, Any]]:
    done = FILER_DONE_RE.findall(log_text or "")
    check(done == [str(n_urls)], f"filer probe did not finish all {n_urls} requests (done={done})")
    results: list[dict[str, Any]] = [{} for _ in range(n_urls)]
    for m in FILER_LINE_RE.finditer(log_text or ""):
        i = int(m.group(1))
        check(i < n_urls and "http" not in results[i], f"unexpected filer probe line {m.group(0)!r}")
        code = m.group(2)
        results[i]["http"] = int(code) if code.isdigit() else None
        check(m.group(3).lstrip("-").isdigit(), f"filer probe rc {m.group(3)!r} is not an integer")
        results[i]["rc"] = int(m.group(3))
    for m in FILER_DATA_RE.finditer(log_text or ""):
        i = int(m.group(2))
        check(i < n_urls, f"unexpected filer probe line {m.group(0)!r}")
        key = "sha256" if m.group(1) == "SHA256" else "size"
        check(key not in results[i], f"duplicate filer probe {key} for request {i}")
        results[i][key] = m.group(3)
    for i, r in enumerate(results):
        check("http" in r, f"filer probe request {i} reported nothing")
    return results


def evaluate_filer_present(result: dict[str, Any], want_sha256: str, want_size: int) -> dict[str, Any]:
    check(
        result.get("http") == 200 and result.get("rc") == 0,
        f"filer does not serve the payload (HTTP {result.get('http')}, wget rc {result.get('rc')})",
    )
    got_sha, got_size = result.get("sha256"), result.get("size")
    check(got_sha == want_sha256, f"filer payload SHA-256 mismatch: got {got_sha}, want {want_sha256}")
    check(str(got_size) == str(want_size), f"filer payload size mismatch: got {got_size}, want {want_size}")
    return {"http": 200, "sha256": got_sha, "size": int(str(got_size))}


def evaluate_filer_written(result: dict[str, Any], what: str) -> dict[str, Any]:
    check(
        result.get("http") in (200, 201) and result.get("rc") == 0,
        f"filer did not accept {what} (HTTP {result.get('http')}, rc {result.get('rc')})",
    )
    return {"http": result["http"]}


def evaluate_filer_absent(result: dict[str, Any], what: str) -> dict[str, Any]:
    """Only an explicit filer 404 proves deletion; unreachable filer fails closed."""
    check(
        result.get("http") == 404,
        f"backing {what} still present or unprovable on the filer (HTTP {result.get('http')}, rc {result.get('rc')})",
    )
    return {"http": 404}


# --- VolumeAttachments -----------------------------------------------------------


def volume_attachments_for(items: Any, pv_name: str, node: str) -> list[dict[str, Any]]:
    out = []
    for va in items or []:
        spec = (va or {}).get("spec") or {}
        if (
            spec.get("attacher") == DRIVER_NAME
            and (spec.get("source") or {}).get("persistentVolumeName") == pv_name
            and spec.get("nodeName") == node
        ):
            out.append(va)
    return out


def evaluate_attached(vas: list[dict[str, Any]]) -> bool:
    return len(vas) == 1 and ((vas[0].get("status") or {}).get("attached") is True)


def evaluate_detached(vas: list[dict[str, Any]]) -> bool:
    """Every VolumeAttachment for the volume must have actually disappeared."""
    return len(vas) == 0


def run_volume_attachments(items: Any, pv_names: set[str], created_driver: bool) -> list[dict[str, Any]]:
    """Every VolumeAttachment belonging to this run's driver or provisioned PVs."""
    out = []
    for va in items or []:
        spec = (va or {}).get("spec") or {}
        if spec.get("attacher") != DRIVER_NAME:
            continue
        pv = (spec.get("source") or {}).get("persistentVolumeName")
        if created_driver or (pv and pv in pv_names):
            out.append(va)
    return out


# --- expansion ---------------------------------------------------------------------


def capacities(pv: Any, pvc: Any) -> tuple[int, int]:
    pv_cap = ((pv or {}).get("spec") or {}).get("capacity", {}).get("storage")
    pvc_cap = ((pvc or {}).get("status") or {}).get("capacity", {}).get("storage")
    return parse_quantity(pv_cap), parse_quantity(pvc_cap)


def check_expansion_baseline(
    pv: Any, pvc: Any, pv_uid: str, pvc_uid: str, requested_bytes: int, target_bytes: int
) -> dict[str, int]:
    """Before the resize: the exact bound pair, both strictly below the target."""
    check(_uid_of(pv) == pv_uid and bool(pv_uid), f"PV uid {_uid_of(pv)!r} != bound PV uid {pv_uid!r}")
    check(_uid_of(pvc) == pvc_uid and bool(pvc_uid), f"PVC uid {_uid_of(pvc)!r} != created PVC uid {pvc_uid!r}")
    pv_cap, pvc_cap = capacities(pv, pvc)
    check(pv_cap >= requested_bytes and pvc_cap >= requested_bytes, f"initial capacity PV={pv_cap} PVC={pvc_cap} < requested {requested_bytes}")
    check(
        pv_cap < target_bytes and pvc_cap < target_bytes,
        f"initial capacity PV={pv_cap} PVC={pvc_cap} already >= target {target_bytes}: growth unprovable",
    )
    return {"pv_initial": pv_cap, "pvc_initial": pvc_cap}


def evaluate_expansion(
    pv: Any,
    pvc: Any,
    pv_uid: str,
    pvc_uid: str,
    baseline: dict[str, int],
    target_bytes: int,
    require_pvc_status: bool = True,
) -> dict[str, int] | None:
    """Grown on the SAME PV uid and PVC uid; a replaced object is fatal.

    With `require_pvc_status=False` only the PV (controller expansion) must
    have grown: PVC status.capacity follows node expansion, which lands on
    the next mount (the reader)."""
    if _uid_of(pv) != pv_uid:
        raise FatalError(f"PV uid changed during expansion ({pv_uid!r} -> {_uid_of(pv)!r})")
    if _uid_of(pvc) != pvc_uid:
        raise FatalError(f"PVC uid changed during expansion ({pvc_uid!r} -> {_uid_of(pvc)!r})")
    pv_cap = parse_quantity(((pv or {}).get("spec") or {}).get("capacity", {}).get("storage"))
    if not (pv_cap >= target_bytes and pv_cap > baseline["pv_initial"]):
        return None
    if not require_pvc_status:
        return {"pv_final": pv_cap}
    pvc_cap = parse_quantity(((pvc or {}).get("status") or {}).get("capacity", {}).get("storage"))
    if pvc_cap >= target_bytes and pvc_cap > baseline["pvc_initial"]:
        return {"pv_final": pv_cap, "pvc_final": pvc_cap}
    return None


def evaluate_pv_reclaim(get_code: int) -> bool:
    """True once the dynamically provisioned PV is NotFound."""
    if get_code == 404:
        return True
    if get_code == 200:
        return False
    raise VerificationError(f"unexpected HTTP {get_code} while waiting for PV deletion")


# --- leader election ---------------------------------------------------------------


def parse_k8s_time(value: Any) -> datetime.datetime:
    check(isinstance(value, str) and value != "", f"missing timestamp {value!r}")
    return datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))


@dataclasses.dataclass(frozen=True)
class LeaseSample:
    t: float  # harness monotonic clock
    uid: str
    holder: str
    transitions: int
    renew: str
    duration_s: int | None


def lease_sample(lease: Any, t: float) -> LeaseSample:
    spec = (lease or {}).get("spec") or {}
    dur = spec.get("leaseDurationSeconds")
    return LeaseSample(
        t=t,
        uid=_uid_of(lease),
        holder=str(spec.get("holderIdentity") or ""),
        transitions=int(spec.get("leaseTransitions") or 0),
        renew=str(spec.get("renewTime") or ""),
        duration_s=dur if isinstance(dur, int) and not isinstance(dur, bool) else None,
    )


def evaluate_lease_samples(
    baseline: LeaseSample,
    samples: list[LeaseSample],
    first_restarts: int,
    last_restarts: int,
    min_window_s: float,
    interval_s: float,
) -> dict[str, Any]:
    """Lease must stay continuously fresh across the whole observation window.

    Freshness is proven twice: on the server clock (consecutive distinct
    renewTimes never further apart than leaseDurationSeconds) and on the
    harness clock (at every sample, the last observed renewal is at most
    leaseDurationSeconds + one sampling interval old). One renewal at t=1s
    with a 15s duration over a 60s window fails both."""
    errors: list[str] = []
    if not baseline.holder:
        errors.append("lease had no holder at the first sample")
    if len(samples) < 2:
        errors.append(f"only {len(samples)} lease samples in the window")
    duration = baseline.duration_s
    if duration is None or duration <= 0:
        errors.append(f"lease has no positive leaseDurationSeconds ({baseline.duration_s!r})")
        duration = 0
    for s in samples:
        if s.uid != baseline.uid:
            errors.append("lease object was recreated during the run")
            break
    for s in samples:
        if s.holder != baseline.holder:
            errors.append(f"lease holder changed {baseline.holder!r} -> {s.holder!r}")
            break
    for s in samples:
        if s.transitions != baseline.transitions:
            errors.append(f"leaseTransitions changed {baseline.transitions} -> {s.transitions}")
            break
    for s in samples:
        if s.duration_s != baseline.duration_s:
            errors.append(f"leaseDurationSeconds changed {baseline.duration_s} -> {s.duration_s}")
            break
    renewals = 0
    if samples and duration > 0:
        try:
            first_time = parse_k8s_time(samples[0].renew)
            first_t = samples[0].t
            prev_time = first_time
            prev_renew = samples[0].renew
            last_change_t = first_t
            prev_t = first_t
            for s in samples[1:]:
                if s.t - prev_t > duration:
                    errors.append(f"lease sampling gap {s.t - prev_t:.1f}s > leaseDurationSeconds {duration}s")
                    break
                prev_t = s.t
                cur = prev_time
                if s.renew != prev_renew:
                    cur = parse_k8s_time(s.renew)
                    gap = (cur - prev_time).total_seconds()
                    if gap <= 0:
                        errors.append(f"lease renewTime went backwards ({prev_renew} -> {s.renew})")
                        break
                    if gap > duration:
                        errors.append(f"lease renewTime gap {gap:.1f}s > leaseDurationSeconds {duration}s (lease expired)")
                        break
                    renewals += 1
                    prev_time, prev_renew, last_change_t = cur, s.renew, s.t
                elif s.t - last_change_t > duration + interval_s:
                    errors.append(
                        f"lease not renewed for {s.t - last_change_t:.1f}s > leaseDurationSeconds {duration}s (expired)"
                    )
                    break
                lag = (s.t - first_t) - (cur - first_time).total_seconds()
                if lag > duration:
                    errors.append(
                        f"lease renewTime lagged {lag:.1f}s behind elapsed clock > leaseDurationSeconds {duration}s (expired)"
                    )
                    break
        except (VerificationError, ValueError) as exc:
            errors.append(f"lease renewTime unreadable: {exc}")
    if samples and renewals == 0 and not any("renew" in e or "expired" in e for e in errors):
        errors.append("lease renewTime did not advance")
    window_s = (samples[-1].t - samples[0].t) if samples else 0.0
    if window_s < min_window_s:
        errors.append(f"observation window {window_s:.1f}s < required {min_window_s:.1f}s")
    if last_restarts != first_restarts:
        errors.append(f"csi-provisioner restarted ({first_restarts} -> {last_restarts})")
    last = samples[-1] if samples else baseline
    return {
        "ok": not errors,
        "errors": errors,
        "holder": last.holder,
        "leaseTransitions": last.transitions,
        "leaseDurationSeconds": baseline.duration_s,
        "renewals_observed": renewals,
        "samples": len(samples),
        "window_s": round(window_s, 1),
    }


def _restart_count_ok(v: Any) -> bool:
    """An explicit, non-negative integer (never bool / None / missing / str)."""
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def container_restarts(pod: Any, container: str) -> int:
    """R5 P1-8: a missing or mistyped restartCount is never read as 0.
    R6 P1-10: exactly ONE status entry may carry the container's name; zero
    or several (contradictory evidence: which count is true?) fail closed."""
    matches = [
        cs
        for cs in ((pod or {}).get("status") or {}).get("containerStatuses") or []
        if isinstance(cs, dict) and cs.get("name") == container
    ]
    check(len(matches) <= 1, f"container {container!r} has {len(matches)} status entries (want exactly 1)")
    check(bool(matches), f"container {container!r} has no status")
    rc = matches[0].get("restartCount")
    check(_restart_count_ok(rc), f"container {container!r} status has no valid restartCount: {rc!r}")
    return int(rc)


def deployment_available(dep: Any) -> bool:
    spec = (dep or {}).get("spec") or {}
    st = (dep or {}).get("status") or {}
    want = spec.get("replicas", 1)
    return (
        st.get("observedGeneration", 0) >= ((dep or {}).get("metadata") or {}).get("generation", 1)
        and st.get("availableReplicas", 0) >= want
        and st.get("updatedReplicas", 0) >= want
    )


def daemonset_ready(ds: Any) -> bool:
    st = (ds or {}).get("status") or {}
    want = st.get("desiredNumberScheduled", 0)
    return want > 0 and st.get("numberReady", 0) == want


# ---------------------------------------------------------------------------
# Waiting
# ---------------------------------------------------------------------------


def wait_until(
    desc: str,
    timeout_s: float,
    interval_s: float,
    fn: Callable[[], Any],
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Any:
    clock = clock or CLOCK
    sleep = sleep or SLEEP
    deadline = clock() + max(float(timeout_s), 0.0)
    last_err: Exception | None = None
    while True:
        try:
            value = fn()
            if value:
                return value
        except FatalError:
            raise
        except (VerificationError, subprocess.TimeoutExpired) as exc:
            last_err = exc
        now = clock()
        if now >= deadline:
            suffix = f" (last error: {last_err})" if last_err else ""
            raise VerificationError(f"timed out after {timeout_s:.0f}s waiting for {desc}{suffix}")
        sleep(min(interval_s, max(0.0, deadline - now)))


def with_retries(
    fn: Callable[[], Any],
    attempts: int = 5,
    sleep: Callable[[float], None] | None = None,
    *,
    deadline: float | None = None,
    clock: Callable[[], float] | None = None,
) -> Any:
    """Retry transient API failures (429 / 5xx / transport / TimeoutExpired) with backoff."""
    sleep = sleep or SLEEP
    clock = clock or CLOCK
    for attempt in range(attempts):
        if deadline is not None and clock() >= deadline:
            raise VerificationError("teardown deadline expired")
        try:
            return fn()
        except (ApiError, subprocess.TimeoutExpired) as exc:
            if isinstance(exc, ApiError) and exc.code not in TRANSIENT_CODES:
                raise
            if attempt == attempts - 1:
                raise
            delay = min(2.0**attempt, 10.0)
            if deadline is not None:
                rem = max(0.0, deadline - clock())
                if rem <= 0.0:
                    raise VerificationError("teardown deadline expired") from exc
                delay = min(delay, rem)
            sleep(delay)
    raise VerificationError("unreachable")  # pragma: no cover


# ---------------------------------------------------------------------------
# Ownership-scoped setup / teardown
# ---------------------------------------------------------------------------

STORAGE_PROVISIONER_ANNOTATIONS = (
    "volume.kubernetes.io/storage-provisioner",
    "volume.beta.kubernetes.io/storage-provisioner",
)


def _nonempty_str(v: Any) -> bool:
    return isinstance(v, str) and v != ""


def _schema_storage_class(item: dict[str, Any]) -> str | None:
    if not _nonempty_str(item.get("provisioner")):
        return "has no provisioner"
    return None


def _schema_pv(item: dict[str, Any]) -> str | None:
    spec = item.get("spec")
    if not isinstance(spec, dict):
        return "has no spec"
    csi = spec.get("csi")
    if csi is not None and not (isinstance(csi, dict) and _nonempty_str(csi.get("driver"))):
        return "has a malformed spec.csi"
    ref = spec.get("claimRef")
    if ref is not None and not isinstance(ref, dict):
        return "has a malformed spec.claimRef"
    return None


def _schema_pvc(item: dict[str, Any]) -> str | None:
    if not isinstance(item.get("spec"), dict):
        return "has no spec"
    if not _nonempty_str(item["metadata"].get("namespace")):
        return "has no metadata.namespace"
    return None


def _schema_volume_attachment(item: dict[str, Any]) -> str | None:
    spec = item.get("spec")
    if not isinstance(spec, dict):
        return "has no spec"
    if not _nonempty_str(spec.get("attacher")):
        return "has no spec.attacher"
    if not _nonempty_str(spec.get("nodeName")):
        return "has no spec.nodeName"
    source = spec.get("source")
    if not isinstance(source, dict):
        return "has no spec.source"
    pv = source.get("persistentVolumeName")
    if pv is None and not isinstance(source.get("inlineVolumeSpec"), dict):
        return "has neither spec.source.persistentVolumeName nor inlineVolumeSpec"
    if pv is not None and not _nonempty_str(pv):
        return "has a malformed spec.source.persistentVolumeName"
    return None


def _schema_csinode(item: dict[str, Any]) -> str | None:
    spec = item.get("spec")
    if not isinstance(spec, dict):
        return "has no spec"
    if "drivers" not in spec:
        return "has no spec.drivers"
    drivers = spec["drivers"]
    if drivers is None:  # upstream encodes an empty driver list as null
        return None
    if not isinstance(drivers, list):
        return "has a non-list spec.drivers"
    for d in drivers:
        if not isinstance(d, dict) or not _nonempty_str(d.get("name")):
            return "has a spec.drivers entry without a name"
    return None


def _schema_pod(item: dict[str, Any]) -> str | None:
    spec = item.get("spec")
    if not isinstance(spec, dict):
        return "has no spec"
    if not isinstance(item.get("status"), dict):
        return "has no status"
    node = spec.get("nodeName")
    if node is not None and not isinstance(node, str):
        return "has a malformed spec.nodeName"
    for field in ("containerStatuses", "initContainerStatuses"):
        statuses = item["status"].get(field)
        if statuses is None:
            continue
        if not isinstance(statuses, list):
            return f"has a non-list status.{field}"
        names: set[str] = set()
        for cs in statuses:
            if not isinstance(cs, dict) or not _nonempty_str(cs.get("name")):
                return f"has a status.{field} entry without a name"
            if cs["name"] in names:  # R6 P1-10: contradictory evidence for one container
                return f"has duplicate status.{field} entries for {cs['name']!r}"
            names.add(cs["name"])
            if not _restart_count_ok(cs.get("restartCount")):  # R5 P1-8
                return f"has container status {cs.get('name')!r} without a valid restartCount"
    return None


# kind -> validator of the fields the harness's filters read: a missing field
# must never read as "absent" (e.g. no spec.attacher -> "not our driver").
ITEM_SCHEMAS: dict[str, Callable[[dict[str, Any]], str | None]] = {
    "StorageClass": _schema_storage_class,
    "PersistentVolume": _schema_pv,
    "PersistentVolumeClaim": _schema_pvc,
    "VolumeAttachment": _schema_volume_attachment,
    "CSINode": _schema_csinode,
    "Pod": _schema_pod,
}


def list_envelope(body: Any, what: str, kind: str | None = None) -> list[dict[str, Any]]:
    """A list response is only evidence when it is a well-formed envelope:
    an object whose `items` is a list of objects, each with named metadata
    and -- for `kind` -- every field the harness's filters rely on
    (`ITEM_SCHEMAS`). `{}`, `{"items": null}`, a metadata-only item or any
    malformed item never reads as "nothing there" (emptiness proves cleanup
    and permits installing the driver)."""
    check(isinstance(body, dict), f"malformed {what} list response: not an object ({type(body).__name__})")
    items = body.get("items")
    check(isinstance(items, list), f"malformed {what} list response: items is {type(items).__name__}, not a list")
    schema = ITEM_SCHEMAS.get(kind or "")
    check(kind is None or schema is not None, f"no item schema for {kind!r}")
    for i, item in enumerate(items):
        check(isinstance(item, dict), f"malformed {what} list response: item {i} is {type(item).__name__}")
        check(isinstance(item.get("metadata"), dict), f"malformed {what} list response: item {i} has no metadata")
        check(_nonempty_str(item["metadata"].get("name")), f"malformed {what} list response: item {i} has no metadata.name")
        problem = schema(item) if schema is not None else None
        check(problem is None, f"malformed {what} list response: item {i} {problem}")
    return items


def _items(api: Any, path: str, what: str, kind: str) -> list[dict[str, Any]]:
    code, body = api.get(path)
    check(code == 200, f"cannot list {what} (HTTP {code})")
    return list_envelope(body, what, kind)


def foreign_storage_consumers(api: Any) -> list[str]:
    """Every pre-existing StorageClass / PV / PVC / VolumeAttachment that uses
    the (global) driver name: a run beside any of them could delete or hijack
    someone else's storage, so its mere presence refuses the run."""
    found: list[str] = []
    driver_classes: set[str] = set()
    for sc in _items(api, "/apis/storage.k8s.io/v1/storageclasses", "StorageClasses", "StorageClass"):
        if sc.get("provisioner") == DRIVER_NAME:
            name = (sc.get("metadata") or {}).get("name")
            driver_classes.add(str(name))
            found.append(f"StorageClass/{name}")
    for pv in _items(api, "/api/v1/persistentvolumes", "PersistentVolumes", "PersistentVolume"):
        meta = pv.get("metadata") or {}
        spec = pv.get("spec") or {}
        if (
            (spec.get("csi") or {}).get("driver") == DRIVER_NAME
            or (meta.get("annotations") or {}).get("pv.kubernetes.io/provisioned-by") == DRIVER_NAME
            or spec.get("storageClassName") in driver_classes
        ):
            found.append(f"PersistentVolume/{meta.get('name')}")
    for pvc in _items(api, "/api/v1/persistentvolumeclaims", "PersistentVolumeClaims", "PersistentVolumeClaim"):
        meta = pvc.get("metadata") or {}
        ann = meta.get("annotations") or {}
        if (
            any(ann.get(a) == DRIVER_NAME for a in STORAGE_PROVISIONER_ANNOTATIONS)
            or (pvc.get("spec") or {}).get("storageClassName") in driver_classes
        ):
            found.append(f"PersistentVolumeClaim/{meta.get('namespace')}/{meta.get('name')}")
    for va in _items(api, "/apis/storage.k8s.io/v1/volumeattachments", "VolumeAttachments", "VolumeAttachment"):
        if (va.get("spec") or {}).get("attacher") == DRIVER_NAME:
            found.append(f"VolumeAttachment/{(va.get('metadata') or {}).get('name')}")
    return found


def preflight_no_foreign_driver(api: Any) -> None:
    """The driver name, its node sockets and its storage are global: refuse to share them."""
    code, _ = api.get(object_path("CSIDriver", DRIVER_NAME))
    if code == 200:
        raise OwnershipError(f"a CSIDriver {DRIVER_NAME!r} already exists (not this run's); refusing to run")
    for item in _items(api, "/apis/storage.k8s.io/v1/csinodes", "CSINodes", "CSINode"):
        if csinode_lists_driver(item, DRIVER_NAME):
            name = (item.get("metadata") or {}).get("name")
            raise OwnershipError(f"CSINode {name!r} already lists {DRIVER_NAME!r}; refusing to run")
    consumers = foreign_storage_consumers(api)
    if consumers:
        raise OwnershipError(
            f"foreign {DRIVER_NAME!r} storage already exists ({', '.join(consumers[:10])}); refusing to run"
        )


def create_owned_namespace(api: Any, names: RunNames, ledger: OwnershipLedger) -> None:
    """Atomic ownership: record pending intent BEFORE create so an interruption
    after server commit is reconciled via GET on our run token."""
    obj = build_namespace(names)
    _, _, path = ledger.mark_pending(obj)
    try:
        created = api.create(obj)
    except ApiError as exc:
        if exc.code == 409:
            ledger.clear_pending(path)
            raise OwnershipError(f"namespace {names.namespace} already exists; it is not this run's") from exc
        raise
    ledger.record(created)


def create_cluster_object(api: Any, obj: dict[str, Any], ledger: OwnershipLedger) -> dict[str, Any]:
    _, _, path = ledger.mark_pending(obj)
    try:
        created = api.create(obj)
    except ApiError as exc:
        if exc.code == 409:
            ledger.clear_pending(path)
            raise OwnershipError(
                f"{obj['kind']}/{obj['metadata']['name']} already exists; it is not this run's"
            ) from exc
        raise
    ledger.record(created)
    return created


@dataclasses.dataclass
class RunState:
    """Creation uids of the run's namespaced storage objects (never re-read
    from a live object: a replacement must never inherit ownership)."""

    pvc_uid: str = ""
    pvc_create_attempted: bool = False
    pv_name: str = ""
    pv_uid: str = ""
    pods: dict[str, str] = dataclasses.field(default_factory=dict)  # name -> creation uid
    pending_pods: list[str] = dataclasses.field(default_factory=list)

    def as_report(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def create_recorded_pod(api: Any, state: RunState, pod: dict[str, Any], token: str) -> str:
    name = pod["metadata"]["name"]
    if name not in state.pending_pods:
        state.pending_pods.append(name)
    try:
        created = api.create(pod)
    except ApiError as exc:
        if exc.code == 409 and name in state.pending_pods:
            state.pending_pods.remove(name)
        raise
    uid = _uid_of(created)
    check(bool(uid), f"created Pod {name} has no uid")
    check(owned_by_run(created, token, uid), f"created Pod {name} does not carry this run's labels")
    with SIGNALS.deferred():  # recorded before the pending intent is dropped
        state.pods[name] = uid
        if name in state.pending_pods:
            state.pending_pods.remove(name)
    return uid


def teardown(
    api: Any,
    ledger: OwnershipLedger,
    names: RunNames,
    state: RunState,
    timeout_s: float = 180.0,
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
    budget_s: float | None = None,
) -> dict[str, Any]:
    """Delete only what this run owns (recorded creation uids, labels, uid
    preconditions), newest first. Every item is an independent step: a
    failing item is recorded and the rest are still attempted; transient API
    errors and subprocess timeouts are retried; the whole teardown is strictly
    bounded by `budget_s`."""
    clock = clock or CLOCK
    sleep = sleep or SLEEP
    deadline = clock() + (budget_s if budget_s is not None else 4 * timeout_s)
    out: dict[str, Any] = {
        "deleted": [],
        "skipped_foreign": [],
        "leaked": [],
        "errors": [],
        "reconciled": [],
        "deadline_expired": False,
    }

    def remaining() -> float:
        return max(0.0, deadline - clock())

    def expired() -> bool:
        return remaining() <= 0.0

    def wait_s() -> float:
        return min(timeout_s, remaining())

    get_has_timeout = "timeout_s" in inspect.signature(api.get).parameters
    del_has_timeout = "timeout_s" in inspect.signature(api.delete).parameters

    def raw_get(path: str) -> tuple[int, Any]:
        rem = remaining()
        if rem <= 0.0:
            out["deadline_expired"] = True
            raise FatalError("teardown deadline expired")
        return api.get(path, timeout_s=rem) if get_has_timeout else api.get(path)

    def raw_delete(path: str, uid: str) -> int:
        rem = remaining()
        if rem <= 0.0:
            out["deadline_expired"] = True
            raise FatalError("teardown deadline expired")
        return api.delete(path, uid, timeout_s=rem) if del_has_timeout else api.delete(path, uid)

    def get(path: str) -> tuple[int, Any]:
        return with_retries(lambda: raw_get(path), sleep=sleep, deadline=deadline, clock=clock)

    def delete(path: str, uid: str) -> int:
        return with_retries(lambda: raw_delete(path, uid), sleep=sleep, deadline=deadline, clock=clock)

    def raw_items(path: str, what: str, kind: str) -> list[dict[str, Any]]:
        code, body = raw_get(path)
        check(code == 200, f"cannot list {what} (HTTP {code})")
        return list_envelope(body, what, kind)

    def list_items(path: str, what: str, kind: str) -> list[dict[str, Any]]:
        return with_retries(lambda: raw_items(path, what, kind), sleep=sleep, deadline=deadline, clock=clock)

    def gone(path: str, uid: str) -> bool:
        code, live = raw_get(path)
        return code == 404 or _uid_of(live) != uid

    def step(label: str, fn: Callable[[], None]) -> None:
        if expired():
            out["deadline_expired"] = True
            out["leaked"].append(f"{label} (teardown deadline expired)")
            return
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - one item never abandons the rest
            if expired():
                out["deadline_expired"] = True
            out["errors"].append(f"{label}: {type(exc).__name__}: {exc}")

    def remove(path: str, uid: str, label: str, owned: Callable[[Any], bool]) -> None:
        if not uid:
            return
        code, live = get(path)
        if code == 404:
            return
        if _uid_of(live) != uid:
            out["skipped_foreign"].append(f"{label} (replaced by uid {_uid_of(live)})")
            return
        if not owned(live):
            out["skipped_foreign"].append(label)
            return
        rc = delete(path, uid)
        if rc == 409:
            out["skipped_foreign"].append(label)
            return
        try:
            wait_until(f"{label} deletion", wait_s(), 1.0, lambda: gone(path, uid), clock, sleep)
            out["deleted"].append(label)
        except VerificationError:
            if expired():
                out["deadline_expired"] = True
            out["leaked"].append(label)

    def by_token(uid: str) -> Callable[[Any], bool]:
        return lambda live: owned_by_run(live, names.token, uid)

    # Reconcile any cluster-scoped create interrupted after server commit.
    for kind, name, path in list(ledger.pending):
        label = f"{kind}/{name}"

        def reconcile_cluster(p: str = path, lb: str = label) -> None:
            code, live = get(p)
            if code == 404:
                ledger.clear_pending(p)
                return
            live_uid = _uid_of(live)
            if code == 200 and owned_by_run(live, names.token, live_uid):
                ledger.record(live)
                out["reconciled"].append(lb)
            else:
                ledger.clear_pending(p)

        step(f"{label} reconcile", reconcile_cluster)

    ns_entry = ledger.find("Namespace")
    ns = names.namespace
    pvs: dict[str, str] = {}
    if state.pv_name and state.pv_uid:
        pvs[state.pv_name] = state.pv_uid

    def ns_state(label: str) -> str:
        """Verify live Namespace UID still matches our recorded Namespace UID."""
        if ns_entry is None:
            return "gone"
        code, live_ns = get(ns_entry.path)
        if code == 404:
            return "gone"
        if _uid_of(live_ns) != ns_entry.uid or not owned_by_run(live_ns, names.token, ns_entry.uid):
            out["skipped_foreign"].append(f"{label} (namespace uid {_uid_of(live_ns)} != {ns_entry.uid})")
            return "foreign"
        return "ok"

    def scan_pvs(dest: dict[str, str]) -> None:
        for pv in list_items("/api/v1/persistentvolumes", "PersistentVolumes", "PersistentVolume"):
            if pv_owned_by_run(pv, names, state.pvc_uid):
                dest.setdefault(str((pv.get("metadata") or {}).get("name")), _uid_of(pv))

    if ns_entry is not None:
        # Reconcile any interrupted Pod creates inside our verified Namespace.
        for pod_name in list(state.pending_pods):
            if pod_name in state.pods:
                state.pending_pods.remove(pod_name)
                continue
            label = f"Pod/{ns}/{pod_name}"
            path = object_path("Pod", pod_name, ns)

            def reconcile_pod(pn: str = pod_name, p: str = path, lb: str = label) -> None:
                if ns_state(lb) != "ok":
                    return
                code, live = get(p)
                if code == 200 and owned_by_run(live, names.token, _uid_of(live)):
                    state.pods[pn] = _uid_of(live)
                    out["reconciled"].append(lb)
                if pn in state.pending_pods:
                    state.pending_pods.remove(pn)

            step(f"{label} reconcile", reconcile_pod)

        # Release the volume while the provisioner can still delete it:
        # payload pods first (pvc-protection), then the PVC, then the PV.
        for pod_name, pod_uid in reversed(list(state.pods.items())):
            label = f"Pod/{ns}/{pod_name}"
            path = object_path("Pod", pod_name, ns)

            def remove_pod(p: str = path, u: str = pod_uid, lb: str = label) -> None:
                if ns_state(lb) != "ok":
                    return
                remove(p, u, lb, by_token(u))

            step(label, remove_pod)

        pvc_label = f"PersistentVolumeClaim/{ns}/{names.pvc}"
        pvc_path = object_path("PersistentVolumeClaim", names.pvc, ns)

        def adopt_unrecorded_pvc() -> None:
            # Only run if PVC creation was actually attempted AND the original
            # Namespace UID still matches.
            if ns_state(pvc_label) != "ok":
                return
            code, live = get(pvc_path)
            if code == 200 and owned_by_run(live, names.token, _uid_of(live)):
                state.pvc_uid = _uid_of(live)
                out["adopted_pvc_uid"] = state.pvc_uid

        if not state.pvc_uid and state.pvc_create_attempted:
            step(f"{pvc_label} lookup", adopt_unrecorded_pvc)

        def remove_pvc() -> None:
            if not state.pvc_uid:
                return
            if ns_state(pvc_label) != "ok":
                return
            remove(pvc_path, state.pvc_uid, pvc_label, by_token(state.pvc_uid))

        if state.pvc_uid:
            step(pvc_label, remove_pvc)

        # Every PV provisioned for our PVC uid, bound or not.
        if state.pvc_uid:
            step("PersistentVolume scan", lambda: scan_pvs(pvs))

        def reclaim_pv(pv_name: str, pv_uid: str) -> None:
            label = f"PersistentVolume/{pv_name}"
            path = object_path("PersistentVolume", pv_name)
            try:
                wait_until(f"PV {pv_name} reclaim", wait_s(), 1.0, lambda: gone(path, pv_uid), clock, sleep)
                return
            except VerificationError:
                pass
            if expired():
                out["deadline_expired"] = True
                out["leaked"].append(label)
                return
            remove(path, pv_uid, label, lambda live: pv_owned_by_run(live, names, state.pvc_uid))

        for pv_name, pv_uid in sorted(pvs.items()):
            step(f"PersistentVolume/{pv_name}", lambda n=pv_name, u=pv_uid: reclaim_pv(n, u))

        step(
            f"Namespace/{ns_entry.name}",
            lambda: remove(ns_entry.path, ns_entry.uid, f"Namespace/{ns_entry.name}", by_token(ns_entry.uid)),
        )

        # Re-scan PVs AFTER namespace/provisioner deletion to catch any PV
        # provisioned by an in-flight call during namespace teardown.
        late_pvs: dict[str, str] = {}
        if state.pvc_uid:
            step("PersistentVolume post-namespace scan", lambda: scan_pvs(late_pvs))
        for pv_name, pv_uid in sorted(late_pvs.items()):
            pvs.setdefault(pv_name, pv_uid)
            label = f"PersistentVolume/{pv_name}"
            path = object_path("PersistentVolume", pv_name)
            step(
                f"{label} (post-namespace)",
                lambda p=path, u=pv_uid, lb=label: remove(p, u, lb, lambda live: pv_owned_by_run(live, names, state.pvc_uid)),
            )
        out["pvs_found"] = sorted(pvs)
        if late_pvs:
            out["late_pvs_found"] = sorted(late_pvs)

    for entry in reversed(ledger.entries):
        if entry.kind == "Namespace":
            continue
        label = f"{entry.kind}/{entry.name}"
        step(label, lambda e=entry, lb=label: remove(e.path, e.uid, lb, by_token(e.uid)))

    if ledger.find("CSIDriver") is not None or pvs or state.pv_name:
        pv_names = set(pvs) | ({state.pv_name} if state.pv_name else set())
        created_driver = ledger.find("CSIDriver") is not None

        def vas_gone() -> bool:
            items = raw_items("/apis/storage.k8s.io/v1/volumeattachments", "VolumeAttachments", "VolumeAttachment")
            return len(run_volume_attachments(items, pv_names, created_driver)) == 0

        def verify_vas_gone() -> None:
            try:
                wait_until("VolumeAttachment disappearance", wait_s(), 1.0, vas_gone, clock, sleep)
                out["volume_attachments_gone"] = True
            except VerificationError:
                if expired():
                    out["deadline_expired"] = True
                out["volume_attachments_gone"] = False
                out["leaked"].append(f"VolumeAttachment(s) for {DRIVER_NAME}")

        step("VolumeAttachment cleanup check", verify_vas_gone)

    if ledger.find("CSIDriver") is not None:

        def unregistered() -> bool:
            return not any(
                csinode_lists_driver(n, DRIVER_NAME) for n in raw_items("/apis/storage.k8s.io/v1/csinodes", "CSINodes", "CSINode")
            )

        def deregistration() -> None:
            try:
                wait_until("CSINode driver deregistration", wait_s(), 1.0, unregistered, clock, sleep)
                out["csinode_unregistered"] = True
            except VerificationError:
                if expired():
                    out["deadline_expired"] = True
                out["csinode_unregistered"] = False
                out["leaked"].append(f"CSINode registration of {DRIVER_NAME}")

        step("CSINode deregistration", deregistration)

    for kind, name, _path in ledger.pending:
        out["leaked"].append(f"{kind}/{name} (unresolved pending create)")

    out["clean"] = (
        not out["leaked"]
        and not out["errors"]
        and not out["skipped_foreign"]
        and not out["deadline_expired"]
    )
    return out


# ---------------------------------------------------------------------------
# Gate run
# ---------------------------------------------------------------------------


def _criterion(ok: bool, **detail: Any) -> dict[str, Any]:
    return {"ok": ok, **detail}


def _has_node_unpublish_evidence(crit: dict[str, Any]) -> bool:
    """Require node-side unpublish evidence (host CSI FUSE mounts observed
    during publish and verified absent after Pod deletion) for gate credit."""
    for role_key in ("writer_payload", "reader_payload"):
        entry = crit.get(role_key)
        if not isinstance(entry, dict):
            return False
        unpub = entry.get("unpublished")
        pub = entry.get("host_publish_mounts")
        if not isinstance(unpub, dict) or unpub.get("host_mounts_gone") is not True:
            return False
        if not isinstance(pub, list) or len(pub) == 0:
            return False
    return True


def finalize_report(report: dict[str, Any]) -> dict[str, Any]:
    """Idempotent verdict. In node-local mode it is only meaningful once
    `node_local_cleanup` is recorded (server stopped, no descendants, cgroup
    and run dir gone): until then, and on any unclean step, it is FAIL."""
    crit = report.setdefault("criteria", {})
    for name in CRITERIA:
        crit.setdefault(name, {"ok": False, "detail": "not reached"})
    reasons: list[str] = [f"criterion {c} failed" for c in CRITERIA if not bool(crit[c].get("ok"))]
    if report.get("error"):
        reasons.append(f"error: {report['error']}")
    if report.get("cancelled"):
        reasons.append(f"cancelled by {', '.join(report['cancelled'])}")
    if report.get("publication_error"):
        reasons.append(f"report publication failed: {report['publication_error']}")
    if report.get("mode") == "node-local":
        cleanup = report.get("node_local_cleanup")
        if not isinstance(cleanup, dict):
            reasons.append("node-local cleanup not completed")
        elif cleanup.get("clean") is not True:
            reasons.append(f"node-local cleanup unclean: {cleanup.get('problems')}")
    passed = not reasons
    node_unpub = _has_node_unpublish_evidence(crit)
    report["node_unpublish_verified"] = node_unpub
    identity = report.get("identity") or {}
    counts = bool(
        passed
        and node_unpub
        and identity.get("target") == "rustkube"
        and identity.get("counts_for_gate") is True
        and not identity.get("allow_control")
        and not report.get("allow_control")
    )
    report["passed"] = passed
    report["counts_for_gate"] = counts
    report["verdict"] = "PASS" if passed else "FAIL"
    report["verdict_reasons"] = reasons
    report["exit_code"] = exit_code_for(report)
    return report


def exit_code_for(report: dict[str, Any]) -> int:
    """The CLI exit status for a finalized report: 0 PASS; 1 when publication
    failed; 128 + signum of the first signal for a cancelled run; else 1."""
    if report.get("passed") is True:
        return 0
    if report.get("publication_error"):
        return 1
    cancelled = report.get("cancelled") or []
    if cancelled:
        try:
            return 128 + int(signal.Signals[str(cancelled[0])])
        except KeyError:
            return 1
    return 1


def run_gate(
    api: Any,
    args: argparse.Namespace,
    versions: dict[str, Any],
    layout: KubeletLayout | None = None,
    host_mounts: Callable[[], list[MountEntry]] | None = None,
    finalize: bool = True,
) -> dict[str, Any]:
    token = args.run_token or new_run_token()
    names = run_names(token)
    report: dict[str, Any] = {
        "gate": GATE,
        "run_token": token,
        "namespace": names.namespace,
        "storage_class": names.storage_class,
        "allow_control": bool(args.allow_control),
        "images": {k: image_ref(versions, k) for k in UPSTREAM_REPOS},
        "criteria": {},
    }
    crit = report["criteria"]
    ledger = OwnershipLedger(token)
    state = RunState()
    ns = names.namespace
    t = args.timeout_s

    def gate_body() -> None:
        nonlocal layout
        # Nothing is created before identity + foreign-driver checks pass, so
        # a refusal leaves an empty ledger and teardown touches nothing.
        code, version = api.get("/version")
        check(code == 200, f"GET /version failed (HTTP {code})")
        report["identity"] = evaluate_identity(version, args.allow_control)
        log(f"target identity: {report['identity']['target']} {report['identity']['version']}")
        preflight_no_foreign_driver(api)
        if layout is None:
            layout = kubelet_layout(
                args.kubelet_root_dir or DEFAULT_KUBELET_ROOT,
                rustkube_csi_root=report["identity"]["target"] == "rustkube",
            )
        report["kubelet_layout"] = dataclasses.asdict(layout)

        create_owned_namespace(api, names, ledger)
        log(f"created owned namespace {ns}")

        svc_ips: dict[str, str] = {}
        for svc in build_backend_services(names):
            created = api.create(svc)
            svc_ips[svc["metadata"]["name"]] = (created.get("spec") or {}).get("clusterIP", "")
        master_ip = svc_ips[f"{names.release}-master"]
        filer_ip = svc_ips[f"{names.release}-filer"]
        check(bool(master_ip) and master_ip != "None", "master Service has no ClusterIP")
        check(bool(filer_ip) and filer_ip != "None", "filer Service has no ClusterIP")
        for dep in build_backend_deployments(names, versions, master_ip):
            api.create(dep)
        for dep in build_backend_deployments(names, versions, master_ip):
            path = object_path("Deployment", dep["metadata"]["name"], ns)
            wait_until(f"{path} available", t, 2.0, lambda p=path: deployment_available(api.get(p)[1]))
        log("SeaweedFS master/volume/filer available")

        cluster_rbac, ns_rbac = build_rbac(names)
        for obj in cluster_rbac:
            create_cluster_object(api, obj, ledger)
        for obj in ns_rbac:
            api.create(obj)
        create_cluster_object(api, build_csidriver(names), ledger)
        create_cluster_object(api, build_storage_class(names), ledger)
        filer_addr = f"{filer_ip}:{SEAWEEDFS_PORTS['filer'][0]}"
        workloads = build_csi_workloads(names, versions, filer_addr, layout)
        for obj in workloads:
            api.create(obj)
        ctrl_path = object_path("Deployment", f"{names.release}-controller", ns)
        wait_until("CSI controller available", t, 2.0, lambda: deployment_available(api.get(ctrl_path)[1]))
        for ds_name in (f"{names.release}-mount", f"{names.release}-node"):
            path = object_path("DaemonSet", ds_name, ns)
            wait_until(f"{path} ready", t, 2.0, lambda p=path: daemonset_ready(api.get(p)[1]))
        log("unmodified SeaweedFS CSI controller + node plugin + mount service ready")

        # 1. CSINode registration on every node running the node plugin.
        def node_plugin_nodes() -> list[str]:
            code, pods = api.get(f"/api/v1/namespaces/{ns}/pods?labelSelector=app%3D{names.release}-node")
            check(code == 200, f"cannot list node plugin pods (HTTP {code})")
            items = list_envelope(pods, "node plugin Pods", "Pod")
            return sorted({(p.get("spec") or {}).get("nodeName", "") for p in items} - {""})

        plugin_nodes = wait_until("node plugin pods scheduled", t, 2.0, node_plugin_nodes)
        regs = []
        for node in plugin_nodes:
            path = object_path("CSINode", node)
            regs.append(
                wait_until(
                    f"CSINode {node} lists {DRIVER_NAME}",
                    t,
                    2.0,
                    lambda p=path, n=node: check_csinode_registration(api.get(p)[1], DRIVER_NAME, n),
                )
            )
        crit["csi_driver_registered"] = _criterion(True, nodes=regs)
        log(f"criterion 1 ok: CSINode registrations {regs}")

        # Leader election baseline.
        lease_path = object_path("Lease", PROVISIONER_LEASE, ns)

        def held_lease() -> Any:
            code, lease = api.get(lease_path)
            return lease if code == 200 and ((lease or {}).get("spec") or {}).get("holderIdentity") else None

        def provisioner_restarts() -> int:
            code, pods = api.get(f"/api/v1/namespaces/{ns}/pods?labelSelector=app%3D{names.release}-controller")
            check(code == 200, f"cannot list controller pods (HTTP {code})")
            items = list_envelope(pods, "CSI controller Pods", "Pod")
            check(len(items) == 1, f"want exactly 1 CSI controller pod, got {len(items)}")
            return container_restarts(items[0], "csi-provisioner")

        lease_baseline = lease_sample(wait_until("external-provisioner lease held", t, 2.0, held_lease), CLOCK())
        restarts_first = provisioner_restarts()

        # 2. Dynamic provisioning (PVC uid recorded at creation).
        payload = os.urandom(args.payload_bytes)
        want_sha = hashlib.sha256(payload).hexdigest()
        report["payload"] = {"sha256": want_sha, "size": len(payload)}
        api.create(build_payload_configmap(names, payload))
        state.pvc_create_attempted = True
        try:
            created_pvc = api.create(build_pvc(names, args.pvc_size))
        except ApiError as exc:
            if exc.code == 409:
                state.pvc_create_attempted = False
            raise
        state.pvc_uid = _uid_of(created_pvc)
        check(bool(state.pvc_uid), "created PVC has no uid")
        check(owned_by_run(created_pvc, token, state.pvc_uid), "created PVC does not carry this run's labels")
        pvc_path = object_path("PersistentVolumeClaim", names.pvc, ns)

        def live_pvc() -> Any:
            code, pvc = api.get(pvc_path)
            if code == 404:
                raise FatalError("this run's PVC disappeared")
            if _uid_of(pvc) != state.pvc_uid:
                raise OwnershipError(f"PVC {names.pvc} was replaced (uid {_uid_of(pvc)} != {state.pvc_uid})")
            return pvc

        def bound_pair() -> Any:
            pvc = live_pvc()
            vol = ((pvc or {}).get("spec") or {}).get("volumeName")
            if not vol or ((pvc or {}).get("status") or {}).get("phase") != "Bound":
                return None
            code, pv = api.get(object_path("PersistentVolume", vol))
            if code != 200 or ((pv.get("spec") or {}).get("claimRef") or {}).get("uid") != state.pvc_uid:
                return None
            return (pvc, pv)

        pvc, pv = wait_until("PVC Bound", t, 2.0, bound_pair)
        bound = check_pvc_bound(pvc, pv, names, state.pvc_uid)
        state.pv_name, state.pv_uid = bound["pv"], bound["pv_uid"]
        pv_path = object_path("PersistentVolume", state.pv_name)
        filer_dir = backing_filer_dir(pv)
        payload_url = filer_url(filer_addr, f"{filer_dir}/{PAYLOAD_FILE}")
        dir_url = filer_url(filer_addr, f"{filer_dir}/")
        crit["pvc_bound"] = _criterion(True, **bound, filer_dir=filer_dir)
        log(f"criterion 2 ok: PVC bound to {state.pv_name}")

        probes = {"n": 0}

        def filer_probe(urls: list[str]) -> list[dict[str, Any]]:
            probes["n"] += 1
            name = f"swfs-filer-probe-{probes['n']}"
            uid = create_recorded_pod(api, state, build_filer_probe_pod(names, versions, name, urls), token)
            path = object_path("Pod", name, ns)

            def done() -> str | None:
                code, live = api.get(path)
                if code == 200 and _uid_of(live) != uid:
                    raise OwnershipError(f"filer probe Pod {name} was replaced")
                st = classify_pod_completion(live, FILER_PROBE_CONTAINER)
                return None if st == "pending" else st

            st = wait_until(f"filer probe {name}", t, 2.0, done)
            logs = api.logs(ns, name, FILER_PROBE_CONTAINER)
            check(st == "succeeded", f"filer probe {name} failed; logs:\n{logs[-2000:]}")
            api.delete(path, uid)
            return parse_filer_probe(logs, len(urls))

        def filer_write(filer_path: str, data: str) -> dict[str, Any]:
            probes["n"] += 1
            name = f"swfs-filer-write-{probes['n']}"
            uid = create_recorded_pod(
                api, state, build_filer_write_pod(names, versions, name, filer_addr, filer_path, data), token
            )
            path = object_path("Pod", name, ns)

            def done() -> str | None:
                code, live = api.get(path)
                if code == 200 and _uid_of(live) != uid:
                    raise OwnershipError(f"filer write Pod {name} was replaced")
                st = classify_pod_completion(live, FILER_WRITE_CONTAINER)
                return None if st == "pending" else st

            st = wait_until(f"filer write {name}", t, 2.0, done)
            logs = api.logs(ns, name, FILER_WRITE_CONTAINER)
            check(st == "succeeded", f"filer write {name} failed; logs:\n{logs[-2000:]}")
            api.delete(path, uid)
            return parse_filer_probe(logs, 1)[0]

        def holding_unpublished(pv_node: str, pod_uid: str) -> bool:
            vas = volume_attachments_for(
                _items(api, "/apis/storage.k8s.io/v1/volumeattachments", "VolumeAttachments", "VolumeAttachment"), state.pv_name, pv_node
            )
            if not evaluate_detached(vas):
                return False
            return host_mounts is None or not host_pod_csi_mounts(host_mounts(), pod_uid)

        def run_payload_pod(role: str) -> dict[str, Any]:
            pod = build_payload_pod(names, versions, role)
            name = pod["metadata"]["name"]
            uid = create_recorded_pod(api, state, pod, token)
            path = object_path("Pod", name, ns)
            seen: dict[str, Any] = {}

            def ready() -> str | None:
                code, live = api.get(path)
                if code == 200 and _uid_of(live) != uid:
                    raise OwnershipError(f"{role} Pod was replaced (uid {_uid_of(live)} != {uid})")
                st = classify_holding_pod(live, role)
                if st == "failed":
                    raise FatalError(f"{role} pod failed; logs:\n{api.logs(ns, name, role)[-2000:]}")
                if st != "running":
                    return None
                seen["node"] = ((live or {}).get("spec") or {}).get("nodeName") or ""
                logs = api.logs(ns, name, role)
                return logs if READY_MARKER in logs else None

            logs = wait_until(f"{role} pod running with payload report", t, 2.0, ready)
            result = verify_payload(want_sha, len(payload), logs, role)
            mount = check_pod_csi_mount(logs, role)
            node = str(seen.get("node") or "")
            check(bool(node), f"{role} pod has no nodeName")
            # Publish evidence while the Pod still holds the volume.
            wait_until(
                f"{role} VolumeAttachment attached",
                t,
                2.0,
                lambda: evaluate_attached(
                    volume_attachments_for(
                        _items(api, "/apis/storage.k8s.io/v1/volumeattachments", "VolumeAttachments", "VolumeAttachment"), state.pv_name, node
                    )
                ),
            )
            host_published: list[str] = []
            if host_mounts is not None:
                host_published = wait_until(
                    f"{role} host SeaweedFS publish mount", t, 2.0, lambda: host_pod_csi_mounts(host_mounts(), uid)
                )
            rc = api.delete(path, uid)
            check(rc in (200, 404), f"{role} pod delete returned HTTP {rc}")
            wait_until(f"{role} pod deleted", t, 2.0, lambda: api.get(path)[0] == 404 or _uid_of(api.get(path)[1]) != uid)
            wait_until(f"{role} volume unpublished + detached", t, 2.0, lambda: holding_unpublished(node, uid))
            return {
                **result,
                "pod_uid": uid,
                "node": node,
                "mount": mount,
                "host_publish_mounts": host_published,
                "unpublished": {"volume_attachment_detached": True, "host_mounts_gone": host_mounts is not None},
            }

        # 3. Writer + independent filer read of the backing file.
        writer = run_payload_pod("writer")
        filer_seen = evaluate_filer_present(filer_probe([payload_url])[0], want_sha, len(payload))
        crit["writer_payload"] = _criterion(True, **writer, filer=filer_seen)
        log("criterion 3 ok: writer wrote payload through the SeaweedFS CSI mount; filer serves it")

        # 5. Expansion between the two mounts (node expansion lands on reader mount).
        target_bytes = parse_quantity(args.resize_to)
        baseline = check_expansion_baseline(
            api.get(pv_path)[1], live_pvc(), state.pv_uid, state.pvc_uid, parse_quantity(args.pvc_size), target_bytes
        )

        def patch_size() -> bool:
            live = live_pvc()
            if not owned_by_run(live, token, state.pvc_uid):
                raise OwnershipError("PVC lost this run's labels")
            rv = ((live.get("metadata") or {}).get("resourceVersion")) or ""
            check(bool(rv), "PVC has no resourceVersion")
            patch = {
                "metadata": {"uid": state.pvc_uid, "resourceVersion": rv},
                "spec": {"resources": {"requests": {"storage": args.resize_to}}},
            }
            try:
                api.patch_merge("PersistentVolumeClaim", names.pvc, ns, patch)
            except ApiError as exc:
                if exc.code == 409:
                    return False
                raise FatalError(f"PVC resize patch failed: {exc}") from exc
            return True

        wait_until("PVC resize patch applied (uid + resourceVersion preconditions)", t, 1.0, patch_size)
        wait_until(
            "PV capacity expanded on the same PV",
            t,
            2.0,
            lambda: evaluate_expansion(
                api.get(pv_path)[1], live_pvc(), state.pv_uid, state.pvc_uid, baseline, target_bytes, require_pvc_status=False
            ),
        )

        # 4. Reader in a new Pod: remount + byte-identical read-back.
        reader = run_payload_pod("reader")
        check(
            reader["mount"]["source"] == writer["mount"]["source"],
            f"reader mounted {reader['mount']['source']!r}, writer {writer['mount']['source']!r}: not the same volume",
        )
        crit["reader_payload"] = _criterion(True, remounted_in_new_pod=reader["pod_uid"] != writer["pod_uid"], **reader)
        check(crit["reader_payload"]["remounted_in_new_pod"], "reader reused the writer Pod uid")
        log("criterion 4 ok: reader read back identical payload through the same SeaweedFS source")

        grown = wait_until(
            "PV + PVC status capacity expanded on the same objects",
            t,
            2.0,
            lambda: evaluate_expansion(api.get(pv_path)[1], live_pvc(), state.pv_uid, state.pvc_uid, baseline, target_bytes),
        )
        crit["volume_expansion"] = _criterion(
            True, requested=args.resize_to, pv_uid=state.pv_uid, pvc_uid=state.pvc_uid, **baseline, **grown
        )
        log(f"criterion 5 ok: volume expanded to {args.resize_to}")

        # 6. Leader election: continuous freshness over a dedicated window.
        duration = lease_baseline.duration_s or 0
        interval = max(min(2.0, duration / 3.0), 0.5)
        samples: list[LeaseSample] = []
        w0 = CLOCK()
        while True:
            code, lease = api.get(lease_path)
            check(code == 200, f"external-provisioner Lease vanished (HTTP {code})")
            samples.append(lease_sample(lease, CLOCK()))
            if CLOCK() - w0 >= args.lease_window_s:
                break
            SLEEP(interval)
        stab = evaluate_lease_samples(
            lease_baseline, samples, restarts_first, provisioner_restarts(), args.lease_window_s, interval
        )
        info = {}
        for lease_name in INFO_LEASES:
            code, lease = api.get(object_path("Lease", lease_name, ns))
            info[lease_name] = ((lease or {}).get("spec") or {}).get("holderIdentity") if code == 200 else None
        stab["other_leases"] = info
        crit["leader_election_stable"] = stab
        check(stab["ok"], f"external-provisioner leader election unstable: {stab['errors']}")
        log("criterion 6 ok: external-provisioner lease continuously fresh")

        # 7. Reclaim: PV object AND backing filer data, proving filer continuity
        #    via an independent sentinel written before reclaim and still intact
        #    with its exact bytes afterwards (defeating a replacement empty filer).
        sentinel_path = f"/rk-swfs-sentinel-{names.token}/sentinel.bin"
        sentinel_url = filer_url(filer_addr, sentinel_path)
        sentinel_data = secrets.token_hex(64)
        sentinel_bytes = sentinel_data.encode("ascii")
        sentinel_sha = hashlib.sha256(sentinel_bytes).hexdigest()
        sentinel_size = len(sentinel_bytes)
        sentinel_write = evaluate_filer_written(filer_write(sentinel_path, sentinel_data), f"sentinel {sentinel_path}")
        # Immediately before the PVC delete, BOTH the independent sentinel
        # and the original payload (exact digest + size) must still be in the
        # backing volume: data lost earlier (e.g. at reader unpublish) would
        # otherwise read as "reclaimed".
        pre_sentinel_res, pre_payload_res = filer_probe([sentinel_url, payload_url])
        sentinel_before = evaluate_filer_present(pre_sentinel_res, sentinel_sha, sentinel_size)
        try:
            payload_before = evaluate_filer_present(pre_payload_res, want_sha, len(payload))
        except VerificationError as exc:
            raise VerificationError(f"payload lost before PVC delete (reclaim unprovable): {exc}") from None

        rc = api.delete(pvc_path, state.pvc_uid)
        check(rc in (200, 404), f"PVC delete returned HTTP {rc}")
        wait_until(
            "PV deleted (NotFound)",
            t,
            2.0,
            lambda: evaluate_pv_reclaim(api.get(pv_path)[0]) or _uid_of(api.get(pv_path)[1]) not in ("", state.pv_uid),
        )
        file_res, dir_res, sentinel_res = filer_probe([payload_url, dir_url, sentinel_url])
        backing = {
            "payload": evaluate_filer_absent(file_res, f"payload {filer_dir}/{PAYLOAD_FILE}"),
            "directory": evaluate_filer_absent(dir_res, f"directory {filer_dir}"),
            "payload_before": payload_before,
            "sentinel_before": {**sentinel_write, **sentinel_before},
            "sentinel_after": evaluate_filer_present(sentinel_res, sentinel_sha, sentinel_size),
        }
        crit["pv_reclaimed"] = _criterion(
            True,
            pv=state.pv_name,
            pv_uid=state.pv_uid,
            filer_dir=filer_dir,
            sentinel_path=sentinel_path,
            backing_deleted=backing,
        )
        log(f"criterion 7 ok: PV {state.pv_name} and its filer data reclaimed (filer sentinel intact)")

    # R4 P1-3: the shield is armed BEFORE the try and only the gate body is
    # cancellable, so a first signal can never land between "the body
    # unwound" and "teardown is shielded" (e.g. right at `finally:` entry).
    with SIGNALS.shielded():  # R4 P1-3: armed before the try
        try:
            with SIGNALS.cancellable("shield"):
                gate_body()
        except Exception as exc:  # noqa: BLE001 - recorded in the report, teardown still runs
            report["error"] = f"{type(exc).__name__}: {exc}"
            log(f"FAIL: {report['error']}")
        finally:  # still shielded: entering teardown cannot be pre-empted
            if args.keep:
                report["teardown"] = {"skipped": "--keep", "ledger": ledger.as_report(), "state": state.as_report()}
                crit["teardown_clean"] = _criterion(False, detail="--keep left resources in place")
            else:
                td = teardown(api, ledger, names, state, timeout_s=args.timeout_s)
                td["ledger"] = ledger.as_report()
                td["state"] = state.as_report()
                report["teardown"] = td
                crit["teardown_clean"] = _criterion(bool(td["clean"]))
        report["cancelled"] = list(SIGNALS.received)
        return finalize_report(report) if finalize else report


# ---------------------------------------------------------------------------
# Node-local mode: release rustkube-server-single as the target
# ---------------------------------------------------------------------------

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def fd_mnt_id(fd: int) -> int:
    """Read the Linux mount ID of an open file descriptor from /proc/self/fdinfo/<fd>."""
    with open(f"/proc/self/fdinfo/{fd}", "r", encoding="ascii") as fh:
        for line in fh:
            if line.startswith("mnt_id:"):
                return int(line.split(":", 1)[1].strip())
    raise VerificationError(f"/proc/self/fdinfo/{fd} has no mnt_id")


def _check_trusted_dir(st: os.stat_result, where: str, euid: int) -> None:
    check(stat.S_ISDIR(st.st_mode), f"{where} is not a directory")
    check(st.st_uid in (0, euid), f"{where} is owned by uid {st.st_uid} (want root or {euid})")
    check(not (st.st_mode & stat.S_IWOTH), f"{where} is world-writable")
    check(not (st.st_mode & stat.S_IWGRP), f"{where} is group-writable")


def open_trusted_dir(path: str, *, anchor: str = "/", create_leaf: bool = False, euid: int | None = None) -> int:
    """Open `path` component by component from `anchor` with O_NOFOLLOW.

    Every component (anchor, non-leaf ancestors, and leaf) must be a real
    directory owned by root or us and neither group- nor world-writable
    (`mode & 0o022 == 0`); a symlink anywhere fails (ELOOP). Production
    always anchors at "/"."""
    euid = os.geteuid() if euid is None else euid
    anchor = canonical_abs_path(anchor, "trust anchor", allow_root=True)
    norm = canonical_abs_path(path, "base dir")
    check(norm == anchor or norm.startswith(anchor.rstrip("/") + "/"), f"{path!r} is not under trust anchor {anchor!r}")
    rel = norm[len(anchor.rstrip("/")) :].strip("/")
    parts = [p for p in rel.split("/") if p]
    check(all(p not in (".", "..") for p in parts), f"refusing unsafe base dir {path!r}")
    fd = os.open(anchor, _DIR_FLAGS)
    try:
        _check_trusted_dir(os.fstat(fd), anchor, euid)
        where = anchor.rstrip("/")
        for i, part in enumerate(parts):
            leaf = i == len(parts) - 1
            where = f"{where}/{part}"
            try:
                nfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not (leaf and create_leaf):
                    raise VerificationError(f"{where} does not exist") from None
                os.mkdir(part, 0o700, dir_fd=fd)
                nfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                raise VerificationError(f"{where} is a symlink or not a directory ({exc.strerror})") from None
            os.close(fd)
            fd = nfd
            _check_trusted_dir(os.fstat(fd), where, euid)
        return fd
    except BaseException:
        os.close(fd)
        raise


@dataclasses.dataclass
class OwnedRunDir:
    """A run dir this process created exclusively, pinned by open dir_fd + (st_dev, st_ino, mnt_id)."""

    base_path: str
    base_fd: int
    base_id: tuple[int, int]
    base_mnt_id: int
    name: str
    dir_fd: int
    dev: int
    ino: int
    mnt_id: int

    @property
    def path(self) -> str:
        return f"{self.base_path.rstrip('/')}/{self.name}"

    def intact(self) -> bool:
        if self.base_fd < 0 or self.dir_fd < 0:
            return False
        try:
            st = os.stat(self.name, dir_fd=self.base_fd, follow_symlinks=False)
            bst = os.fstat(self.base_fd)
            fst = os.fstat(self.dir_fd)
            lst = os.lstat(self.path)
            live_fd = os.open(self.path, _DIR_FLAGS)
            try:
                live_st = os.fstat(live_fd)
                live_mnt = fd_mnt_id(live_fd)
            finally:
                os.close(live_fd)
            pin_mnt = fd_mnt_id(self.dir_fd)
            base_mnt = fd_mnt_id(self.base_fd)
        except (OSError, VerificationError):
            return False
        return (
            stat.S_ISDIR(st.st_mode)
            and stat.S_ISDIR(fst.st_mode)
            and stat.S_ISDIR(lst.st_mode)
            and stat.S_ISDIR(live_st.st_mode)
            and (st.st_dev, st.st_ino) == (self.dev, self.ino)
            and (fst.st_dev, fst.st_ino) == (self.dev, self.ino)
            and (lst.st_dev, lst.st_ino) == (self.dev, self.ino)
            and (live_st.st_dev, live_st.st_ino) == (self.dev, self.ino)
            and (bst.st_dev, bst.st_ino) == self.base_id
            and pin_mnt == self.mnt_id
            and live_mnt == self.mnt_id
            and base_mnt == self.base_mnt_id
        )

    def exists(self) -> bool:
        if self.base_fd < 0:
            return False
        try:
            os.stat(self.name, dir_fd=self.base_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True

    def close_dir(self) -> None:
        if self.dir_fd >= 0:
            fd, self.dir_fd = self.dir_fd, -1
            with contextlib.suppress(OSError):
                os.close(fd)

    def close(self) -> None:
        self.close_dir()
        if self.base_fd >= 0:
            fd, self.base_fd = self.base_fd, -1
            with contextlib.suppress(OSError):
                os.close(fd)


def acquire_run_dir(base_path: str, base_fd: int) -> OwnedRunDir:
    """mkdir(2) is atomic + exclusive: only a directory this call created is ours."""
    norm_base = canonical_abs_path(base_path, "base dir")
    bst = os.fstat(base_fd)
    base_mnt = fd_mnt_id(base_fd)
    for _ in range(16):
        name = RUN_DIR_PREFIX + secrets.token_hex(RUN_DIR_TOKEN_BYTES)
        try:
            os.mkdir(name, 0o700, dir_fd=base_fd)
        except FileExistsError:
            continue
        try:
            dir_fd = os.open(name, _DIR_FLAGS, dir_fd=base_fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.rmdir(name, dir_fd=base_fd)
            raise
        try:
            st = os.fstat(dir_fd)
            mnt_id = fd_mnt_id(dir_fd)
        except BaseException:
            os.close(dir_fd)
            with contextlib.suppress(OSError):
                os.rmdir(name, dir_fd=base_fd)
            raise
        return OwnedRunDir(
            base_path=norm_base,
            base_fd=base_fd,
            base_id=(bst.st_dev, bst.st_ino),
            base_mnt_id=base_mnt,
            name=name,
            dir_fd=dir_fd,
            dev=st.st_dev,
            ino=st.st_ino,
            mnt_id=mnt_id,
        )
    raise VerificationError("could not create a unique run dir")


def libc_umount_detach(mount_point: bytes) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.umount2(ctypes.c_char_p(mount_point), MNT_DETACH) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), mount_point)


def libc_set_child_subreaper() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def read_self_mountinfo() -> bytes:
    with open("/proc/self/mountinfo", "rb") as fh:
        return fh.read()


def rmtree_pinned(dir_fd: int, dev: int, mnt_id: int) -> None:
    """Empty the directory open at `dir_fd` via openat/unlinkat only.

    Every subdirectory is opened relative to its pinned parent with
    O_NOFOLLOW | O_DIRECTORY, must match the (dev, ino) its lstat showed,
    stay on `dev` AND -- checked on the OPENED fd before descending -- on the
    run dir's mount `mnt_id` (a same-filesystem bind mount that appeared after
    the mountinfo snapshot has the same st_dev but its own mount ID; an
    unreadable mount ID fails closed). Entries are removed with
    unlinkat(AT_REMOVEDIR); symlinks are unlinked, never followed.

    Every subdirectory stays open across its own unlinkat and must then
    report st_nlink == 0 on that fd (R5 P1-7), so a directory swapped in
    under the same name is never mistaken for the one we emptied. R6 P1-9:
    BEFORE rmdir(name) the pinned child must still be linked
    (st_nlink > 0 -- if someone already unlinked it, any directory now at
    `name` is a replacement) and `name` must still be its (st_dev, st_ino);
    otherwise rmdir is never called, so a replacement is never removed.

    Entries are listed through a fresh openat(dir_fd, ".") (the pinned
    directory itself, no name lookup): a long-held directory fd may not
    report entries created after it was opened (btrfs readdir horizon)."""
    list_fd = os.open(".", _DIR_FLAGS, dir_fd=dir_fd)
    try:
        lst = os.fstat(list_fd)
        pst = os.fstat(dir_fd)
        check((lst.st_dev, lst.st_ino) == (pst.st_dev, pst.st_ino), "pinned directory changed while listing it")
        names = os.listdir(list_fd)
    finally:
        os.close(list_fd)
    for name in names:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            check(st.st_dev == dev, f"refusing to cross a mount at {name!r}")
            child = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
            try:
                cst = os.fstat(child)
                check((cst.st_dev, cst.st_ino) == (st.st_dev, st.st_ino), f"{name!r} changed while opening it")
                check(fd_mnt_id(child) == mnt_id, f"refusing to cross a mount at {name!r} (mount ID differs)")
                rmtree_pinned(child, dev, mnt_id)
                # R6 P1-9: never rmdir(name) unless `name` still is our linked, pinned child.
                check(os.fstat(child).st_nlink > 0, f"{name!r}: the pinned directory was already unlinked; refusing rmdir of whatever is at its name")
                now = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                check((now.st_dev, now.st_ino) == (cst.st_dev, cst.st_ino), f"{name!r} no longer names the pinned directory; refusing rmdir")
                # R5 P1-7: the child fd stays open across rmdir(name): only OUR
                # inode losing its last link proves it was removed (a directory
                # swapped in under `name` would be the one rmdir'd otherwise).
                os.rmdir(name, dir_fd=dir_fd)
                check(os.fstat(child).st_nlink == 0, f"{name!r}: the pinned directory is still linked after rmdir (a replacement was removed instead)")
            finally:
                os.close(child)
        else:
            os.unlink(name, dir_fd=dir_fd)


def remove_run_dir(
    rd: OwnedRunDir | None,
    read_mountinfo: Callable[[], bytes],
    umount: Callable[[bytes], None],
) -> dict[str, Any]:
    """Detach every mount beneath the run dir, then rmtree it only if no mount
    remains and its (dev, ino) identity is still the one we created."""
    res: dict[str, Any] = {"created": rd is not None, "removed": False, "mounts_detached": [], "mounts_left": [], "error": None}
    if rd is None:
        return res
    try:
        if not rd.intact():
            res["error"] = "run dir identity changed (or vanished); refusing to remove it"
            return res
        root = os.fsencode(canonical_abs_path(rd.path, "run dir"))
        found = mounts_beneath(parse_mountinfo(read_mountinfo()), root)
        for mp in sorted(set(found), key=len, reverse=True):
            if not rd.intact():
                res["error"] = "run dir identity changed before umount; refusing to unmount"
                return res
            try:
                umount(mp)
                res["mounts_detached"].append(mp.decode(errors="replace"))
            except OSError as exc:
                if exc.errno not in (errno.EINVAL, errno.ENOENT):  # already gone with its parent
                    res.setdefault("umount_errors", []).append(f"{mp!r}: {exc}")
        left = mounts_beneath(parse_mountinfo(read_mountinfo()), root)
        if left:
            res["mounts_left"] = [m.decode(errors="replace") for m in left]
            res["error"] = f"{len(left)} mount(s) remain beneath the run dir; refusing rmtree"
            return res
        if not rd.intact():
            res["error"] = "run dir identity changed before rmtree; refusing to remove it"
            return res
        # Contents are removed strictly through the pinned dir fd (never by
        # name from the base), then the entry itself only if `rd.name` still
        # is the pinned (dev, ino).
        rmtree_pinned(rd.dir_fd, rd.dev, rd.mnt_id)
        st = os.stat(rd.name, dir_fd=rd.base_fd, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (rd.dev, rd.ino):
            res["error"] = "run dir entry replaced during removal; refusing to unlink it"
            return res
        os.rmdir(rd.name, dir_fd=rd.base_fd)
        # R4 P1-6: the identity check and rmdir(name) are two pathname
        # operations; only the still-open pinned fd proves that it was OUR
        # inode that got unlinked (a replacement swapped in between would be
        # removed instead, and the name would read as gone).
        res["removed"] = os.fstat(rd.dir_fd).st_nlink == 0
        if not res["removed"]:
            res["error"] = "the pinned run dir is still linked after rmdir (a replacement was removed instead)"
    except Exception as exc:  # noqa: BLE001 - fail closed, reported
        res["error"] = f"{type(exc).__name__}: {exc}"
    return res


def read_proc_table(proc_dir: str = "/proc") -> dict[int, tuple[int, int, int, int | None]]:
    """pid -> (ppid, pgrp, session, starttime) of every LIVE process (zombies
    are dead: they can never run again, and an unreaped leader must stay
    one). The starttime pins WHICH process a pid named at snapshot time."""
    return {
        pid: (ppid, pgrp, sid, start)
        for pid, (state, ppid, pgrp, sid, start) in proc_stat_rows(proc_dir).items()
        if not _dead(state)
    }


def proc_link(pid: int, proc_dir: str = "/proc") -> tuple[int, int | None] | None:
    """(ppid, starttime) of `pid` read now; None once it is gone (fail closed
    on any other error)."""
    try:
        with open(f"{proc_dir}/{pid}/stat", "rb") as fh:
            raw = fh.read()
    except (FileNotFoundError, ProcessLookupError):
        return None
    row = _parse_stat(raw)
    return None if row is None else (row[1], row[4])


def unreaped_children(keep: int | None) -> list[int]:
    """Our dead, not yet reaped children (other than `keep`)."""
    me = os.getpid()
    return sorted(
        pid for pid, (state, ppid, _pgrp, _sid, _start) in proc_stat_rows().items() if pid != keep and ppid == me and _dead(state)
    )


def ancestry_problem(
    link: Callable[[int], "tuple[int, int | None] | None"], pid: int, starttime: int | None, root: int
) -> str | None:
    """R6 P1-8: None iff `pid` (with `starttime`) provably descends from
    `root` through `link` (pid -> (ppid, starttime)): every hop is read, each
    child started no earlier than its parent (a parent pid recycled after
    the child was created has a LATER starttime than that child -- causality
    exposes it; clock-tick granularity is the only limit), and the walk
    reaches `root` (our own, live pid: never recycled). Otherwise the reason."""
    seen: set[int] = set()
    cur, want = pid, starttime
    child_start: int | None = None
    while True:
        got = link(cur)
        if got is None:
            return f"pid {cur} in the ancestry of {pid} is gone"
        ppid, start = got
        if start is None:
            return f"pid {cur} has no starttime"
        if want is not None and start != want:
            return f"pid {cur} no longer is the process from the snapshot"
        if child_start is not None and child_start < start:
            return f"ancestor {cur} started after its child (recycled pid)"
        if ppid == root:
            return None
        if ppid <= 1 or cur in seen or len(seen) > 4096:
            return f"pid {pid} does not descend from {root}"
        seen.add(cur)
        cur, want, child_start = ppid, None, start


def find_descendants(table: dict[int, tuple[Any, ...]], ancestor: int, server_sid: int | None) -> list[int]:
    """Processes below us (live ppid chain: we are the child subreaper), or in
    the server's session / group. Callers pass `server_sid` ONLY while the
    server leader is our unreaped child (`peek_exit`): after it is reaped the
    number may belong to an unrelated session and proves nothing."""
    out = []
    for pid, row in table.items():
        ppid, pgrp, sid = row[0], row[1], row[2]
        if pid == ancestor:
            continue
        if server_sid is not None and server_sid > 0 and (sid == server_sid or pgrp == server_sid):
            out.append(pid)
            continue
        seen: set[int] = set()
        p = ppid
        while p and p not in seen:
            if p == ancestor:
                out.append(pid)
                break
            seen.add(p)
            p = (table.get(p) or (0,))[0]
    return sorted(out)


@dataclasses.dataclass
class OwnedCgroup:
    """A cgroup dir this process created exclusively, pinned by open dir_fd + (st_dev, st_ino, mnt_id)."""

    root_path: str
    name: str
    path: str
    dir_fd: int
    dev: int
    ino: int
    mnt_id: int
    created: bool = True
    root_fd: int = -1  # R5 P1-6: the parent the cgroup was created in, pinned

    def fd_matches(self) -> bool:
        if self.dir_fd < 0:
            return False
        try:
            fst = os.fstat(self.dir_fd)
            pin_mnt = fd_mnt_id(self.dir_fd)
        except (OSError, VerificationError):
            return False
        return (
            stat.S_ISDIR(fst.st_mode)
            and (fst.st_dev, fst.st_ino) == (self.dev, self.ino)
            and pin_mnt == self.mnt_id
        )

    def intact(self) -> bool:
        if not self.fd_matches():
            return False
        try:
            lst = os.lstat(self.path)
            live_fd = os.open(self.path, _DIR_FLAGS)
            try:
                live_st = os.fstat(live_fd)
                live_mnt = fd_mnt_id(live_fd)
            finally:
                os.close(live_fd)
        except (OSError, VerificationError):
            return False
        return (
            stat.S_ISDIR(lst.st_mode)
            and stat.S_ISDIR(live_st.st_mode)
            and (lst.st_dev, lst.st_ino) == (self.dev, self.ino)
            and (live_st.st_dev, live_st.st_ino) == (self.dev, self.ino)
            and live_mnt == self.mnt_id
        )

    def close(self) -> None:
        for attr in ("dir_fd", "root_fd"):
            fd = getattr(self, attr)
            if fd >= 0:
                setattr(self, attr, -1)
                with contextlib.suppress(OSError):
                    os.close(fd)


CGROUP2_SUPER_MAGIC = 0x63677270


def fd_fs_magic(fd: int) -> int:
    """statfs(2) f_type of an open fd (the first `__fsword_t` of struct statfs)."""
    libc = ctypes.CDLL(None, use_errno=True)
    buf = ctypes.create_string_buffer(512)  # >= sizeof(struct statfs) on every Linux ABI
    if libc.fstatfs(ctypes.c_int(fd), buf) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return ctypes.c_long.from_buffer(buf).value & 0xFFFFFFFF


def pinned_cgroup_removed(cg: OwnedCgroup, parent_fd: int) -> bool:
    """R6 P1-4: was OUR pinned cgroup inode removed?

    On an ordinary filesystem the still-open fd reporting st_nlink == 0 is
    the proof. cgroup2 is kernfs: its attribute read synthesizes a
    directory's link count (subdirs + 2) even on the still-open fd of a
    removed cgroup, so there the proof is instead that BOTH (a) the removed
    kernfs node is dead -- openat(<pinned cgroup fd>, "cgroup.procs") fails
    with ENOENT (a live cgroup always has it, wherever it was renamed to) --
    AND (b) its name in the pinned parent no longer resolves to the pinned
    (st_dev, st_ino). Any other error propagates (fail closed)."""
    if os.fstat(cg.dir_fd).st_nlink == 0:
        return True
    if fd_fs_magic(cg.dir_fd) != CGROUP2_SUPER_MAGIC:
        return False  # an ordinary directory that is still linked: not removed
    try:
        probe = os.open("cgroup.procs", os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=cg.dir_fd)
    except FileNotFoundError:
        pass  # (a) the kernfs node behind our fd is dead
    else:
        os.close(probe)
        return False  # our cgroup is alive (possibly renamed away)
    try:
        st = os.stat(cg.name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return True  # (b) the name is gone too
    return (st.st_dev, st.st_ino) != (cg.dev, cg.ino)


def remove_owned_cgroup(cg: OwnedCgroup) -> tuple[bool, str | None]:
    """R5 P1-6: rmdir the cgroup by name inside its PINNED parent fd, only
    while that name still is the pinned (st_dev, st_ino), and call it removed
    only when the pinned cgroup fd itself proves our inode was removed
    (`pinned_cgroup_removed`: st_nlink == 0, or on cgroup2 / kernfs -- whose
    link count stays subdirs + 2 even after removal (R6 P1-4) -- a dead
    kernfs node whose name no longer resolves to it).

    A name that no longer resolves proves nothing by itself (the cgroup may
    have been renamed and still exist), and rmdir(name) may hit a
    replacement swapped in after the identity check: only our own inode
    being removed authorizes the run-dir removal. Returns (removed, error)."""
    check(cg.fd_matches(), f"cgroup {cg.path} pinned fd identity changed; refusing rmdir")
    if os.fstat(cg.dir_fd).st_nlink == 0:
        return True, None  # already unlinked (our inode, not the name)
    if not cg.intact():
        return False, "cgroup identity changed before rmdir; refusing to remove it"
    parent_fd = cg.root_fd
    opened = parent_fd < 0
    if opened:
        parent_fd = os.open(cg.root_path, _DIR_FLAGS)
    try:
        st = os.stat(cg.name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (cg.dev, cg.ino):
            return False, "cgroup name in its pinned parent is not the pinned cgroup; refusing rmdir"
        os.rmdir(cg.name, dir_fd=parent_fd)
        removed = pinned_cgroup_removed(cg, parent_fd)  # R5 P1-6 / R6 P1-4: our inode really was removed
    finally:
        if opened:
            os.close(parent_fd)
    if removed:
        return True, None
    return False, "the pinned cgroup is still linked after rmdir (a replacement was removed instead)"


def create_owned_cgroup(root: str, name: str) -> OwnedCgroup:
    norm_root = canonical_abs_path(root, "cgroup root")
    check(bool(name) and "/" not in name and name not in (".", ".."), f"unsafe cgroup name {name!r}")
    root_fd = os.open(norm_root, _DIR_FLAGS)
    try:
        os.mkdir(name, 0o755, dir_fd=root_fd)  # exclusive: a pre-existing cgroup is never adopted
        try:
            dir_fd = os.open(name, _DIR_FLAGS, dir_fd=root_fd)
            try:
                st = os.fstat(dir_fd)
                mnt_id = fd_mnt_id(dir_fd)
            except BaseException:
                os.close(dir_fd)
                raise
        except BaseException:
            with contextlib.suppress(OSError):
                os.rmdir(name, dir_fd=root_fd)
            raise
    except BaseException:
        os.close(root_fd)
        raise
    return OwnedCgroup(
        root_path=norm_root,
        name=name,
        path=f"{norm_root}/{name}",
        dir_fd=dir_fd,
        dev=st.st_dev,
        ino=st.st_ino,
        mnt_id=mnt_id,
        created=True,
        root_fd=root_fd,
    )


def cgroup_populated(cg: OwnedCgroup) -> bool | None:
    check(cg.fd_matches(), f"cgroup {cg.path} pinned fd identity changed")
    try:
        fd = os.open("cgroup.events", os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=cg.dir_fd)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "r", encoding="ascii") as fh:
        for line in fh:
            key, _, val = line.strip().partition(" ")
            if key == "populated":
                return val == "1"
    raise VerificationError(f"{cg.path}/cgroup.events has no populated key")


def set_cgroup_frozen(cg: OwnedCgroup, frozen: bool, timeout_s: float = 5.0) -> None:
    """R6 P1-7: write cgroup.freeze through the pinned cgroup fd; when
    freezing, wait (bounded) until cgroup.events reports `frozen 1` -- only
    then can no task of the subtree fork or exit. Raises otherwise."""
    check(cg.fd_matches(), f"cgroup {cg.path} pinned fd identity changed; refusing cgroup.freeze")
    fd = os.open("cgroup.freeze", os.O_WRONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=cg.dir_fd)
    try:
        os.write(fd, b"1" if frozen else b"0")
    finally:
        os.close(fd)
    if not frozen:
        return
    deadline = time.monotonic() + timeout_s
    while True:
        events_file = os.open("cgroup.events", os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=cg.dir_fd)
        with os.fdopen(events_file, "r", encoding="ascii") as fh:
            events = dict(line.strip().partition(" ")[::2] for line in fh if line.strip())
        if events.get("frozen") == "1":
            return
        check(time.monotonic() < deadline, f"cgroup {cg.path} never reported frozen 1")
        time.sleep(0.01)


def cgroup_procs(cg: OwnedCgroup) -> list[int]:
    """R6 P1-7: every pid in the pinned cgroup's subtree (cgroup.procs of the
    cgroup and of each child cgroup, walked by openat / O_NOFOLLOW from the
    pinned fd). Read errors propagate (fail closed)."""
    check(cg.fd_matches(), f"cgroup {cg.path} pinned fd identity changed")
    out: list[int] = []

    def walk(dir_fd: int, depth: int) -> None:
        check(depth < 64, f"cgroup {cg.path} nests too deeply")
        fd = os.open("cgroup.procs", os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=dir_fd)
        with os.fdopen(fd, "r", encoding="ascii") as fh:
            out.extend(int(x) for x in fh.read().split())
        list_fd = os.open(".", _DIR_FLAGS, dir_fd=dir_fd)
        try:
            names = os.listdir(list_fd)
        finally:
            os.close(list_fd)
        for name in names:
            if stat.S_ISDIR(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode):
                child = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
                try:
                    walk(child, depth + 1)
                finally:
                    os.close(child)

    walk(cg.dir_fd, 0)
    return sorted(set(out))


def cgroup_kill(cg: OwnedCgroup) -> None:
    check(cg.fd_matches(), f"cgroup {cg.path} pinned fd identity changed; refusing cgroup.kill")
    fd = os.open("cgroup.kill", os.O_WRONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=cg.dir_fd)
    try:
        os.write(fd, b"1")
    finally:
        os.close(fd)


@dataclasses.dataclass
class NodeOps:
    """OS seams of node-local mode (replaced by fakes in unit tests)."""

    geteuid: Callable[[], int] = os.geteuid
    owner_uid: Callable[[], int] = os.geteuid  # who may own trusted dirs (besides root)
    getpid: Callable[[], int] = os.getpid
    popen: Callable[..., Any] = subprocess.Popen
    set_subreaper: Callable[[], None] = libc_set_child_subreaper
    read_mountinfo: Callable[[], bytes] = read_self_mountinfo
    umount: Callable[[bytes], None] = libc_umount_detach
    proc_table: Callable[[], dict[int, tuple[Any, ...]]] = read_proc_table
    # R5 P1-5: descendants are signalled only through a pidfd whose process is
    # re-verified (starttime) after the pidfd was opened -- never os.kill(pid).
    pidfd_open: Callable[[int], int] = lambda pid: os.pidfd_open(pid)
    proc_starttime: Callable[[int], int | None] = lambda pid: proc_starttime(pid)
    pidfd_send_signal: Callable[[int, int], None] = lambda fd, sig: signal.pidfd_send_signal(fd, sig)
    # R6 P1-8: (ppid, starttime) of a pid read now, for the ancestry re-walk after the pidfd pins it.
    proc_link: Callable[[int], "tuple[int, int | None] | None"] = lambda pid: proc_link(pid)
    # R6 P1-7: the frozen drainage confirmation.
    freeze_cgroup: Callable[[OwnedCgroup, bool], None] = lambda cg, frozen: set_cgroup_frozen(cg, frozen)
    cgroup_procs: Callable[[OwnedCgroup], list[int]] = lambda cg: cgroup_procs(cg)
    unreaped_children: Callable[[int | None], list[int]] = lambda keep: unreaped_children(keep)
    killpg: Callable[[int, int], None] = os.killpg
    reap: Callable[[int | None], None] = lambda keep: _reap_zombies(keep)
    peek_exit: Callable[[Any], int | None] = lambda proc: peek_exit(proc.pid)
    reap_leader: Callable[[Any], Any] = lambda proc: proc.wait()
    cgroup_root: str = CGROUP_ROOT
    trust_anchor: str = "/"
    detect_ip: Callable[[], str] = lambda: detect_host_ipv4()
    readyz: Callable[[str, str], bool] = lambda kubectl, kubeconfig: _kubectl_readyz(kubectl, kubeconfig)
    make_api: Callable[[str, str], Any] = lambda kubectl, kubeconfig: KubectlApi(kubectl, kubeconfig)
    run_gate: Callable[..., dict[str, Any]] = lambda *a, **kw: run_gate(*a, **kw)
    term_timeout_s: float = 60.0
    kill_timeout_s: float = 30.0
    drain_timeout_s: float = 30.0


def _reap_zombies(keep: int | None) -> None:
    """Reap our dead children (orphans reparented to us, the subreaper) by
    their own pids -- never waitpid(-1): the server leader `keep` must stay
    unreaped until its descendants are confirmed gone."""
    me = os.getpid()
    for pid, (state, ppid, _pgrp, _sid, _start) in proc_stat_rows().items():
        if pid != keep and ppid == me and _dead(state):
            with contextlib.suppress(ChildProcessError, OSError):
                os.waitpid(pid, os.WNOHANG)


def _kubectl_readyz(kubectl: str, kubeconfig: str) -> bool:
    r = run_owned([kubectl, f"--kubeconfig={kubeconfig}", "get", "--raw", "/readyz"], timeout=30)
    return r.returncode == 0 and r.stdout.strip() == "ok"


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("0.0.0.0", 0))
        return int(s.getsockname()[1])


def detect_host_ipv4() -> str:
    proc = run_owned(["ip", "-4", "-o", "route", "get", "192.0.2.1"], timeout=30)
    m = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)\b", proc.stdout)
    check(m is not None and not m.group(1).startswith("127."), "could not detect a non-loopback node IPv4")
    return m.group(1) if m else ""


def build_server_cmd(
    bin_dir: str,
    run_dir: str,
    *,
    node_ip: str,
    api_port: int,
    metrics_port: int,
    cgroup_parent: str,
    cni_conf_dir: str,
    cni_bin_dir: str,
) -> list[str]:
    """`rustkube-server-single server --single-node ...` (cli.rs requires the
    `server` subcommand first). The API listens on 0.0.0.0 and advertises a
    non-loopback node IP, so `default/kubernetes` is published and in-pod CSI
    sidecars reach the API (config.rs never advertises a loopback listener)."""
    check(
        re.fullmatch(r"\d+\.\d+\.\d+\.\d+", node_ip or "") is not None
        and not node_ip.startswith("127.")
        and node_ip != "0.0.0.0",
        f"node-local needs a non-loopback node IPv4 (got {node_ip!r})",
    )
    run = run_dir.rstrip("/")
    return [
        f"{bin_dir.rstrip('/')}/rustkube-server-single",
        "server",
        "--single-node",
        "--spawn-runtime", "--stop-runtime-on-exit",
        "--data-dir", f"{run}/data",
        "--kubeconfig", f"{run}/admin.kubeconfig",
        "--bind-addr", f"0.0.0.0:{api_port}",
        "--advertise-host", node_ip,
        "--metrics-bind-addr", f"127.0.0.1:{metrics_port}",
        "--node-ip", node_ip,
        "--pod-cidr", "10.244.0.0/16",
        "--runtime-socket", f"{run}/rt/rt.sock",
        "--runtime-bin-dir", bin_dir,
        "--rt-cgroup-parent", cgroup_parent,
        "--cni-conf-dir", cni_conf_dir,
        "--cni-bin-dir", cni_bin_dir,
    ]


def write_cni_config(run_dir: pathlib.Path) -> pathlib.Path:
    conf_dir = run_dir / "cni" / "net.d"
    ipam_dir = run_dir / "cni" / "ipam"
    conf_dir.mkdir(parents=True)
    ipam_dir.mkdir(parents=True)
    conf = {
        "cniVersion": "1.0.0",
        "name": "rk-seaweedfs-csi",
        "plugins": [
            {
                "type": "ptp",
                "ipMasq": True,
                "ipam": {
                    "type": "host-local",
                    "dataDir": str(ipam_dir),
                    "ranges": [[{"subnet": "10.244.0.0/24", "gateway": "10.244.0.1"}]],
                    "routes": [{"dst": "0.0.0.0/0"}],
                },
            }
        ],
    }
    (conf_dir / "10-rk-seaweedfs-csi.conflist").write_text(json.dumps(conf, indent=2), encoding="utf-8")
    return conf_dir


def log_tail(path: pathlib.Path, n: int = 2000) -> str:
    try:
        return path.read_bytes()[-n:].decode(errors="replace")
    except OSError:
        return ""


def _await_exit(proc: Any, ops: NodeOps, timeout_s: float) -> int | None:
    deadline = CLOCK() + timeout_s
    while True:
        rc = ops.peek_exit(proc)
        if rc is not None or CLOCK() >= deadline:
            return rc
        SLEEP(0.05)


def signal_descendant(
    ops: NodeOps,
    pid: int,
    starttime: int | None,
    sig: int,
    *,
    ancestry: "tuple[dict[int, tuple[Any, ...]], int] | None" = None,
) -> str:
    """R5 P1-5: signal the process a /proc snapshot saw as `pid` with
    `starttime` -- and only that process. A pidfd is opened FIRST (it pins
    whichever process holds the pid now); only then is /proc/<pid>/stat
    re-read: the same starttime proves the pidfd's process is the one from
    the snapshot (a process alive at both reads holds the pid throughout),
    so the signal goes through the pidfd and can never reach a recycled pid.

    'signalled' | 'gone' (exited) | 'stale' (the pid now names another
    process: ours exited) | 'unsignalable: ...' (no pidfd / no starttime /
    send error) -- the caller treats the last as a survivor. Never falls back
    to a numeric kill().

    R6 P1-8: `ancestry=(snapshot table, root)` -- for a process matched only
    by its ppid chain -- also proves the whole chain: causally consistent in
    the snapshot, and RE-WALKED from the live /proc (`ops.proc_link`) after
    the pidfd pins the process, every hop causal and ending at `root` (us).
    A chain built from a recycled intermediate pid fails that walk: 'stale',
    never signalled (the next fresh scan decides whether it is ours)."""
    if starttime is None:
        return "unsignalable: no starttime in the process snapshot"
    if ancestry is not None:
        table, root = ancestry

        def snap(p: int) -> tuple[int, int | None] | None:
            row = table.get(p)
            return None if row is None else (row[0], row[3] if len(row) > 3 else None)

        if ancestry_problem(snap, pid, starttime, root) is not None:  # R6 P1-8: acausal snapshot chain
            return "stale"
    try:
        fd = ops.pidfd_open(pid)
    except ProcessLookupError:
        return "gone"
    except Exception as exc:  # noqa: BLE001 - ENOSYS, EPERM, ... : never a numeric kill
        return f"unsignalable: pidfd_open: {exc}"
    try:
        try:
            now = ops.proc_starttime(pid)  # R5 P1-5: re-verified AFTER the pidfd pins it
        except Exception as exc:  # noqa: BLE001
            return f"unsignalable: starttime: {exc}"
        if now is None:
            return "gone"
        if now != starttime:
            return "stale"
        if ancestry is not None:
            try:
                problem = ancestry_problem(ops.proc_link, pid, starttime, ancestry[1])  # R6 P1-8: re-walked now
            except Exception as exc:  # noqa: BLE001
                return f"unsignalable: ancestry: {exc}"
            if problem is not None:
                return "stale"
        try:
            ops.pidfd_send_signal(fd, sig)
        except ProcessLookupError:
            return "gone"
        except Exception as exc:  # noqa: BLE001
            return f"unsignalable: pidfd_send_signal: {exc}"
        return "signalled"
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def stop_server(proc: Any, ops: NodeOps) -> dict[str, Any]:
    """SIGTERM the server's whole process group (it runs in its own session),
    escalating to SIGKILL of the group. The leader is NOT reaped here: it
    stays our unreaped child (so its group / session id stays ours) until
    `node_local_cleanup` has confirmed every descendant gone."""
    res: dict[str, Any] = {"started": proc is not None, "exit_code": None, "forced_kill": False}
    if proc is None:
        return res
    rc = ops.peek_exit(proc)
    if rc is None:
        with contextlib.suppress(ProcessLookupError):
            ops.killpg(proc.pid, signal.SIGTERM)
        rc = _await_exit(proc, ops, ops.term_timeout_s)
        if rc is None:
            with contextlib.suppress(ProcessLookupError):
                ops.killpg(proc.pid, signal.SIGKILL)
            res["forced_kill"] = True
            rc = _await_exit(proc, ops, ops.kill_timeout_s)
            if rc is None:
                raise FatalError("rustkube-server-single survived SIGKILL")
    res["exit_code"] = rc
    return res


def node_local_cleanup(
    proc: Any, rd: OwnedRunDir | None, cg: OwnedCgroup | None, keep: bool, ops: NodeOps
) -> dict[str, Any]:
    """Shutdown + every post-shutdown check, in order; `clean` only if all pass."""
    problems: list[str] = []
    out: dict[str, Any] = {}
    try:
        out["server"] = stop_server(proc, ops)
    except Exception as exc:  # noqa: BLE001
        out["server"] = {"error": f"{type(exc).__name__}: {exc}"}
        problems.append("server shutdown failed")
    srv = out["server"]
    if srv.get("forced_kill"):
        problems.append("server needed SIGKILL")
    if srv.get("started") and srv.get("exit_code") != 0:
        problems.append(f"server exit code {srv.get('exit_code')}")

    # Processes the server left behind (its process group / session, or
    # reparented to us as child subreaper): every fresh snapshot is SIGKILLed
    # and reaped until none remains, bounded by drain_timeout_s. Nothing on
    # disk is removed until that drainage is confirmed.
    drained = False
    leader = getattr(proc, "pid", None)

    def leader_held() -> bool:
        """The server leader is still our UNREAPED child: its pid -- its
        session and group id -- cannot have been recycled."""
        if proc is None:
            return False
        try:
            ops.peek_exit(proc)
        except ChildProcessError:
            return False
        return True

    def frozen_scan(sid: int | None) -> tuple[dict[int, tuple[Any, ...]], list[int], list[int], list[int]]:
        """R6 P1-7: one descendant scan taken while nothing can fork or exit
        unseen: the pinned server group is SIGSTOPped (only while its leader
        is held) and the runtime cgroup frozen (`frozen 1` confirmed). Returns
        (table, live descendants, our unreaped zombie children, runtime
        cgroup members). A zombie child appearing means a descendant exited
        since the last reap -- it may have forked first -- so the caller
        reaps and rescans. Any failure to freeze propagates (fail closed);
        the group / cgroup are always thawed afterwards."""
        stopped = frozen = False
        try:
            if sid and leader_held():
                stopped = True
                ops.killpg(sid, signal.SIGSTOP)
            if cg is not None and cg.created:
                frozen = True
                ops.freeze_cgroup(cg, True)
            table = ops.proc_table()
            found = find_descendants(table, ops.getpid(), sid)
            zombies = ops.unreaped_children(leader)
            members = ops.cgroup_procs(cg) if frozen and cg is not None else []
            return table, found, zombies, members
        finally:
            if frozen and cg is not None:
                with contextlib.suppress(Exception):
                    ops.freeze_cgroup(cg, False)
            if stopped:
                with contextlib.suppress(OSError):
                    ops.killpg(sid or 0, signal.SIGCONT)

    try:
        deadline = CLOCK() + ops.drain_timeout_s
        first: list[int] | None = None
        killed: list[int] = []
        unsignalable: dict[str, str] = {}
        while True:
            ops.reap(leader)
            held = leader_held()
            if proc is not None and not held and "leader_lost" not in out:
                out["leader_lost"] = True
                problems.append("server leader reaped before its descendants were drained; session membership unprovable")
            sid = leader if held else None  # R4 P1-1: never match an exited, reaped leader's number
            table = ops.proc_table()
            left = find_descendants(table, ops.getpid(), sid)
            first = sorted(set(first or []) | set(left))  # every descendant any scan saw outlived shutdown
            members: list[int] = []
            if not left:
                # R6 P1-7: an unfrozen listing is no snapshot (a descendant can fork after the
                # listing and exit before its stat is read): drainage is only ever declared on a
                # frozen scan that also finds no new zombie child and an empty runtime cgroup.
                table, left, zombies, members = frozen_scan(sid)
                if not left and not zombies and not members:
                    drained = True
                    break
                first = sorted(set(first) | set(left) | set(members))
            if CLOCK() >= deadline:
                break
            if sid and leader_held():
                with contextlib.suppress(OSError):
                    ops.killpg(sid, signal.SIGKILL)
            if members and cg is not None:
                with contextlib.suppress(OSError, VerificationError):
                    cgroup_kill(cg)  # R6 P1-8: cgroup membership, never a /proc ppid walk
            me = ops.getpid()
            for pid in left:
                row = table.get(pid) or ()
                start = row[3] if len(row) > 3 else None
                pinned = bool(sid) and len(row) > 2 and sid in (row[1], row[2])  # group / session of the held leader
                outcome = signal_descendant(
                    ops, pid, start, signal.SIGKILL, ancestry=None if pinned else (table, me)
                )  # R5 P1-5: pidfd, re-verified; R6 P1-8: ppid-chain matches re-walk their ancestry
                if outcome.startswith("unsignalable"):
                    unsignalable[str(pid)] = outcome
                elif outcome == "signalled" and pid not in killed:
                    killed.append(pid)
            SLEEP(0.05)
        out["descendants_left"] = first or []
        if first:
            problems.append(f"{len(first)} server descendant process(es) survived shutdown")
            out["descendants_killed"] = killed
        if unsignalable:  # R5 P1-5: a descendant we could not signal safely is a survivor
            out["descendants_unsignalable"] = unsignalable
            problems.append(f"{len(unsignalable)} descendant process(es) could not be signalled through a verified pidfd")
            drained = False
        out["descendants_drained"] = drained
        if not drained:
            out["descendants_alive"] = left
            problems.append(f"{len(left)} descendant process(es) still alive after SIGKILL; refusing filesystem cleanup")
        elif proc is not None and leader_held():
            # Only now -- every descendant confirmed gone -- the leader is reaped, once.
            ops.reap_leader(proc)
            out["server"]["leader_reaped"] = True
    except Exception as exc:  # noqa: BLE001 - e.g. R6 P1-7: the group / cgroup could not be frozen
        drained = False
        out["descendants_drained"] = False
        out["descendants_error"] = f"{type(exc).__name__}: {exc}"
        problems.append("descendant check failed")

    cg_res: dict[str, Any] = {"created": bool(cg and cg.created), "populated": None, "removed": False}
    if cg is not None and cg.created and not drained:
        cg_res["error"] = "processes not confirmed gone; refusing to remove the cgroup"
        problems.append("cgroup left in place (processes not drained)")
        cg.close()
    elif cg is not None and cg.created:
        try:
            cg_res["populated"] = cgroup_populated(cg)
            if cg_res["populated"]:
                problems.append("cgroup still populated after shutdown")
                with contextlib.suppress(OSError):
                    cgroup_kill(cg)
                cg_deadline = CLOCK() + ops.drain_timeout_s
                while cgroup_populated(cg) and CLOCK() < cg_deadline:
                    SLEEP(0.05)
            # R4 P1-4: a fresh read after the bounded drain, never the earlier scan.
            cg_res["populated_final"] = cgroup_populated(cg)
            if cg_res["populated_final"]:
                raise VerificationError("cgroup still populated after cgroup.kill (drain timed out); refusing rmdir")
            # R5 P1-6: removal is proven on the pinned cgroup fd (st_nlink == 0), never by a name lookup.
            removed, cg_err = remove_owned_cgroup(cg)
            cg_res["removed"] = removed
            if cg_err is not None:
                cg_res["error"] = cg_err
                problems.append("cgroup identity changed" if "identity" in cg_err else "cgroup not proven removed")
        except Exception as exc:  # noqa: BLE001
            cg_res["error"] = f"{type(exc).__name__}: {exc}"
            problems.append("cgroup could not be removed")
        finally:
            cg.close()
    out["cgroup"] = cg_res

    # R4 P1-4: the run dir goes only after BOTH an empty process scan AND a
    # cgroup confirmed empty and removed (or never created).
    cg_clear = cg is None or not cg.created or cg_res["removed"] is True
    if keep:
        out["run_dir"] = {"created": rd is not None, "removed": False, "error": "--keep"}
        problems.append("--keep left the run dir in place")
    elif not drained:
        out["run_dir"] = {
            "created": rd is not None,
            "removed": False,
            "error": "processes not confirmed gone; refusing to remove the run dir",
        }
        problems.append("run dir left in place (processes not drained)")
    elif not cg_clear:
        out["run_dir"] = {
            "created": rd is not None,
            "removed": False,
            "error": "cgroup not confirmed empty and removed; refusing to remove the run dir",
        }
        problems.append("run dir left in place (cgroup not confirmed empty)")
    else:
        out["run_dir"] = remove_run_dir(rd, ops.read_mountinfo, ops.umount)
        if rd is not None and not out["run_dir"]["removed"]:
            problems.append(f"run dir not removed: {out['run_dir'].get('error')}")
    if rd is not None:
        rd.close()
    out["problems"] = problems
    out["clean"] = not problems
    return out


def run_node_local(args: argparse.Namespace, versions: dict[str, Any], ops: NodeOps | None = None) -> dict[str, Any]:
    ops = ops or NodeOps()
    report: dict[str, Any] = {"gate": GATE, "mode": "node-local", "criteria": {}}
    proc: Any = None
    rd: OwnedRunDir | None = None
    cg: OwnedCgroup | None = None

    def node_body() -> None:
        nonlocal report, proc, rd, cg
        check(ops.geteuid() == 0, "--node-local needs root (privileged CSI pods, mounts, cgroups)")
        bin_dir = pathlib.Path(args.bin_dir).resolve()
        for b in SERVER_BINS:
            check((bin_dir / b).is_file(), f"missing release binary {bin_dir / b}")
        cni_bin = pathlib.Path(args.cni_bin_dir).resolve()
        for plugin in ("ptp", "host-local"):
            check((cni_bin / plugin).is_file(), f"missing CNI plugin {cni_bin / plugin}")
        ops.set_subreaper()
        work_dir = canonical_abs_path(args.work_dir, "--work-dir")
        # Ownership transfers: a signal is held from each exclusive create
        # (mkdir / spawn) until its handle is assigned, so cleanup always
        # sees what was created.
        with SIGNALS.deferred():
            base_fd = open_trusted_dir(work_dir, anchor=ops.trust_anchor, create_leaf=True, euid=ops.owner_uid())
            try:
                rd = acquire_run_dir(work_dir, base_fd)
            except BaseException:
                os.close(base_fd)
                raise
        run_dir = pathlib.Path(rd.path)
        report["run_dir"] = rd.path
        layout = node_local_layout(rd.path)
        validate_socket_paths(layout, runtime_socket=f"{rd.path}/rt/rt.sock")
        with SIGNALS.deferred():
            cg = create_owned_cgroup(ops.cgroup_root, f"rkswfs-{rd.name[len(RUN_DIR_PREFIX):]}")
        (run_dir / "rt").mkdir(mode=0o700)
        conf_dir = write_cni_config(run_dir)
        cmd = build_server_cmd(
            str(bin_dir),
            rd.path,
            node_ip=ops.detect_ip(),
            api_port=pick_free_port(),
            metrics_port=pick_free_port(),
            cgroup_parent=cg.path,
            cni_conf_dir=str(conf_dir),
            cni_bin_dir=str(cni_bin),
        )
        report["server_cmd"] = cmd
        server_log = run_dir / "server.log"
        kubeconfig = run_dir / "admin.kubeconfig"
        check(rd.intact(), "run dir identity changed before server launch")
        log("starting release rustkube-server-single (node-local)")
        with open(server_log, "wb") as fh, SIGNALS.deferred():
            proc = ops.popen(cmd, stdout=fh, stderr=subprocess.STDOUT, start_new_session=True)

        def ready() -> bool:
            rc = ops.peek_exit(proc)  # R5 P1-3: never reaps; the leader stays pinned for cleanup
            if rc is not None:
                raise FatalError(f"rustkube-server-single exited rc={rc} before /readyz; log tail:\n{log_tail(server_log)}")
            return kubeconfig.is_file() and ops.readyz(args.kubectl, str(kubeconfig))

        wait_until("rustkube-server-single /readyz", 120.0, 0.5, ready)
        for d in (layout.plugins_dir, layout.registration_dir, layout.csi_dir):
            if d:
                os.makedirs(d, mode=0o750, exist_ok=True)
        api = ops.make_api(args.kubectl, str(kubeconfig))
        report = ops.run_gate(
            api,
            args,
            versions,
            layout=layout,
            host_mounts=lambda: parse_mountinfo(ops.read_mountinfo()),
            finalize=False,
        )
        report["run_dir"] = rd.path
        report["server_cmd"] = cmd

    # R4 P1-3: armed before the try (only the body is cancellable): a first
    # signal at `finally:` entry can never skip the node-local cleanup.
    with SIGNALS.shielded():  # R4 P1-3: node-local, armed before the try
        try:
            with SIGNALS.cancellable("shield"):
                node_body()
        except Exception as exc:  # noqa: BLE001 - startup failures / cancellation
            report.setdefault("error", f"{type(exc).__name__}: {exc}")
            log(f"FAIL: {report['error']}")
        finally:  # still shielded: entering cleanup cannot be pre-empted
            report["mode"] = "node-local"
            report["node_local_cleanup"] = node_local_cleanup(proc, rd, cg, args.keep, ops)
        # The verdict exists only now: after shutdown, descendant, cgroup, mount
        # and run-dir checks.
        report["cancelled"] = list(SIGNALS.received)
        return finalize_report(report)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=f"{GATE}: unmodified SeaweedFS CSI driver on RustKube")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--kubeconfig", help="run against this cluster (RustKube unless --allow-control)")
    mode.add_argument("--node-local", action="store_true", help="as root: start release rustkube-server-single")
    p.add_argument("--allow-control", action="store_true", help="control run on any target; report never counts")
    p.add_argument("--bin-dir", help="--node-local: dir with release rustkube-server-single/anchor/rt/launch")
    p.add_argument("--cni-bin-dir", help="--node-local: dir with the ptp + host-local CNI plugins")
    p.add_argument(
        "--work-dir",
        default=DEFAULT_WORK_DIR,
        help="--node-local: trusted base dir (root-owned ancestors, none world-writable) for run dirs",
    )
    p.add_argument("--kubectl", default="kubectl")
    p.add_argument(
        "--kubelet-root-dir",
        default=None,
        help=f"--kubeconfig: kubelet root on the nodes (default {DEFAULT_KUBELET_ROOT}); node-local derives it",
    )
    p.add_argument("--pvc-size", default="1Gi")
    p.add_argument("--resize-to", default="2Gi")
    p.add_argument("--payload-bytes", type=int, default=64 * 1024)
    p.add_argument("--lease-window-s", type=float, default=60.0)
    p.add_argument("--timeout-s", type=float, default=300.0)
    p.add_argument("--run-token", help=argparse.SUPPRESS)
    p.add_argument("--keep", action="store_true", help="debug: skip teardown (run never passes)")
    p.add_argument("--report-out", help="write the JSON report here")
    return p.parse_args(argv)


def validate_cli_args(args: argparse.Namespace) -> None:
    if args.node_local:
        check(bool(args.bin_dir), "--node-local requires --bin-dir")
        check(bool(args.cni_bin_dir), "--node-local requires --cni-bin-dir")
        check(not args.allow_control, "--allow-control is meaningless with --node-local")
        check(
            args.kubelet_root_dir is None,
            "--kubelet-root-dir is derived from the server's --data-dir in --node-local mode",
        )
        wd = canonical_abs_path(str(args.work_dir or ""), "--work-dir")
        args.work_dir = wd
        sample_run = f"{wd}/{RUN_DIR_PREFIX}{'0' * (RUN_DIR_TOKEN_BYTES * 2)}"
        validate_socket_paths(node_local_layout(sample_run), runtime_socket=f"{sample_run}/rt/rt.sock")
    else:
        check(bool(args.kubeconfig), "--kubeconfig is required without --node-local")
        root = canonical_abs_path(str(args.kubelet_root_dir or DEFAULT_KUBELET_ROOT), "--kubelet-root-dir")
        args.kubelet_root_dir = root
        validate_socket_paths(kubelet_layout(root, rustkube_csi_root=False))
    check(1 <= args.payload_bytes <= 512 * 1024, "--payload-bytes must be in [1, 524288] (ConfigMap limit)")
    check(parse_quantity(args.resize_to) > parse_quantity(args.pvc_size), "--resize-to must exceed --pvc-size")
    check(args.lease_window_s >= 10, "--lease-window-s must be >= 10")
    check(args.timeout_s >= 30, "--timeout-s must be >= 30")
    if args.run_token:
        run_names(args.run_token)


class ReportFile:
    """One atomic publication at `dest`, split into its steps so the caller
    can place the commit decision exactly: `write_temp` (exclusive O_CREAT |
    O_EXCL | O_NOFOLLOW temp in the destination dir, full write, fsync),
    `commit` (os.replace -- THE commit point; it replaces a planted symlink
    itself, never its target), `sync` (directory fsync; errors propagate),
    `close` (directory close; errors propagate). Before the commit every
    failure removes the temp file and leaves `dest` untouched.

    R5 P1-2: the parent directory is opened once (O_DIRECTORY | O_NOFOLLOW)
    and a duplicate of that fd (`pin_fd`) stays open across the rename, the
    directory fsync / close AND any retraction (`retract`), which therefore
    acts on the directory the verdict was committed into -- never on
    whatever the pathname resolves to later -- and only while the name still
    holds the committed inode (`committed_id`). `release()` drops the pin.

    R6 P1-2: publication AND retraction for one destination are serialized
    by an exclusive `flock` on `.<base>.lock`, opened (O_NOFOLLOW) inside the
    pinned parent (`lock()`). It is taken before the commit decision and held
    continuously across os.replace, the directory fsync / close and -- if
    those fail -- the identity verification and the retraction's own
    replace / unlink, until `release()`. Co-operating publishers (every
    `ReportFile` user) therefore never interleave with us: no other harness
    can replace `base` between our final (st_dev, st_ino) check and the
    operation it authorizes. A writer that does NOT take the lock can still
    replace the name at any instant; then the (st_dev, st_ino) verification
    made under the lock, immediately before each replace / unlink, refuses
    to overwrite or unlink its file (outside the single-syscall window that
    no userspace check can close)."""

    def __init__(self, dest: str, *, dir_fd: int | None = None) -> None:
        abs_dest = os.path.abspath(dest)
        parent, base = os.path.split(abs_dest)
        check(bool(base) and base not in (".", ".."), f"invalid report path {dest!r}")
        self.dest = abs_dest
        self.base = base
        self.tmp: str | None = None
        self.tmp_id: tuple[int, int] | None = None
        self.committed_id: tuple[int, int] | None = None
        self.lock_fd = -1
        if dir_fd is None:
            self.dir_fd = os.open(parent or "/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        else:
            self.dir_fd = os.dup(dir_fd)  # the caller's pinned parent, never a fresh path lookup
        try:
            self.pin_fd = os.dup(self.dir_fd)
        except BaseException:
            os.close(self.dir_fd)
            raise

    def lock(self) -> None:
        """R6 P1-2: take the destination's exclusive publication lock (bounded wait)."""
        if self.lock_fd >= 0:
            return
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(f".{self.base}.lock", flags, 0o600, dir_fd=self.pin_fd)
        try:
            check(stat.S_ISREG(os.fstat(fd).st_mode), f"lock file for {self.dest} is not a regular file")
            deadline = time.monotonic() + REPORT_LOCK_TIMEOUT_S
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise VerificationError(f"another publisher holds the lock for {self.dest}") from None
                    time.sleep(0.01)
        except BaseException:
            os.close(fd)
            raise
        self.lock_fd = fd

    def write_temp(self, data: bytes) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = -1
        for _ in range(16):
            tmp = f".{self.base}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(tmp, flags, 0o644, dir_fd=self.dir_fd)
            except FileExistsError:
                continue
            self.tmp = tmp
            break
        check(fd >= 0, f"could not create a unique temp file next to {self.dest}")
        try:
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                if n <= 0:
                    raise OSError(errno.EIO, "short write publishing the report")
                view = view[n:]
            os.fsync(fd)
            fst = os.fstat(fd)
            self.tmp_id = (fst.st_dev, fst.st_ino)
            fd, closing = -1, fd
            os.close(closing)
        except BaseException:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            self.discard_temp()
            raise

    def discard_temp(self) -> None:
        if self.tmp is not None:
            tmp, self.tmp = self.tmp, None
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=self.dir_fd)

    def commit(self) -> None:
        check(self.tmp is not None, "no temp report to commit")
        try:
            os.replace(self.tmp, self.base, src_dir_fd=self.dir_fd, dst_dir_fd=self.dir_fd)
        except BaseException:
            self.discard_temp()
            raise
        self.tmp = None
        self.committed_id = self.tmp_id

    def sync(self) -> None:
        os.fsync(self.dir_fd)  # R4 P1-9: durability of the rename; never suppressed

    def close(self) -> None:
        fd, self.dir_fd = self.dir_fd, -1  # the fd is gone even when close() reports EIO
        if fd >= 0:
            os.close(fd)

    def release(self) -> None:
        """Drop the pinned parent and the publication lock (after the last
        possible retraction)."""
        for attr in ("lock_fd", "pin_fd"):
            fd = getattr(self, attr)
            setattr(self, attr, -1)
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)  # closing the lock fd releases the flock

    def abort(self) -> None:
        self.discard_temp()
        with contextlib.suppress(OSError):
            self.close()
        self.release()

    def names_committed(self) -> bool:
        """`base` inside the PINNED parent is still the inode we committed.
        Only ENOENT reads as "no"; any other lookup error (EACCES, EIO, ...)
        propagates: an unverifiable identity is never taken as ours."""
        if self.committed_id is None or self.pin_fd < 0:
            return False
        try:
            st = os.stat(self.base, dir_fd=self.pin_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == self.committed_id

    def retract(self, encode: Callable[[dict[str, Any]], bytes]) -> dict[str, Any]:
        """R5 P1-2: a failure AFTER the commit point. The committed file must
        never keep a verdict the exit status contradicts: through the pinned
        parent only, under the publication lock (R6 P1-2), and only while
        `base` still names the committed inode, atomically replace it with
        the FAIL report (`encode(recovery)`, so the file carries its own
        recovery record), else unlink it. Returns the structured
        `publication_recovery` (retracted / action / error); a destination
        that no longer names our inode is left untouched.

        R6 P1-1: never raises. Any error -- an identity check failing with
        EACCES / EIO, an unexpected exception -- is recorded in the returned
        record (`retracted: False`) so finalization always reaches stdout."""
        try:
            return self._retract(encode)
        except Exception as exc:  # noqa: BLE001 - R6 P1-1: recorded, never escapes finalization
            return {
                "committed": True,
                "retracted": False,
                "action": None,
                "error": f"retraction aborted (identity unverifiable, left untouched): {type(exc).__name__}: {exc}",
            }

    def _retract(self, encode: Callable[[dict[str, Any]], bytes]) -> dict[str, Any]:
        replaced = {"committed": True, "retracted": True, "action": "replaced with the FAIL report", "error": None}
        res: dict[str, Any] = {"committed": True, "retracted": False, "action": None, "error": None}
        if not self.names_committed():
            res["error"] = f"{self.dest} no longer names the committed report in its pinned directory; left untouched"
            return res
        replace_error: str | None = None
        rp: ReportFile | None = None
        try:
            rp = ReportFile(self.dest, dir_fd=self.pin_fd)  # R5 P1-2: the pinned parent, not the pathname
            rp.write_temp(encode(replaced))
            if not self.names_committed():
                rp.abort()
                res["error"] = f"{self.dest} was replaced during retraction; left untouched"
                return res
            rp.commit()
        except Exception as exc:  # noqa: BLE001 - fall back to unlinking the committed file
            replace_error = f"{type(exc).__name__}: {exc}"
            if rp is not None:
                rp.abort()
        else:
            with contextlib.suppress(OSError):
                rp.sync()  # the FAIL verdict is what `dest` names; durability is best effort
            with contextlib.suppress(OSError):
                rp.close()
            rp.release()
            return replaced
        try:
            if not self.names_committed():
                res["error"] = f"replace failed ({replace_error}) and {self.dest} no longer names the committed report"
                return res
            os.unlink(self.base, dir_fd=self.pin_fd)
        except OSError as exc:
            res["error"] = f"could not replace ({replace_error}) or remove the committed report: {type(exc).__name__}: {exc}"
            return res
        with contextlib.suppress(OSError):
            os.fsync(self.pin_fd)
        res.update(retracted=True, action="removed", error=None, replace_error=replace_error)
        return res


def publish_report(dest: str, data: bytes) -> None:
    """Atomically publish `data` at `dest` (`ReportFile`, all steps, under the
    destination's publication lock); raises on any failure, including the
    directory fsync / close after the rename."""
    pub = ReportFile(dest)
    try:
        pub.write_temp(data)
        pub.lock()
        pub.commit()
        pub.sync()
    except BaseException:
        pub.abort()
        raise
    pub.close()
    pub.release()


def emit_stdout(text: str) -> bool:
    """Best-effort stdout copy of the report. A closed pipe never changes the
    exit status: stdout is pointed at /dev/null so interpreter shutdown does
    not fail flushing it either."""
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
        return True
    except (BrokenPipeError, OSError, ValueError):
        with contextlib.suppress(Exception):
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)
        return False


def _snapshot_verdict(report: dict[str, Any]) -> int:
    """Finalize with every signal recorded so far; returns that count (a
    later signal is caught by the commit checks in `finalize_and_publish`)."""
    seen = len(SIGNALS.received)
    report["cancelled"] = list(SIGNALS.received)
    finalize_report(report)
    return seen


def _encode(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


PUBLISH_ATTEMPTS = 8
REPORT_LOCK_TIMEOUT_S = 30.0


def finalize_and_publish(report: dict[str, Any], report_out: str | None) -> int:
    """Runs shielded. ONE explicit atomic publication boundary:

    verdict snapshot -> temp write + fsync -> publication lock (R6 P1-2) ->
    [SIGTERM / SIGINT blocked in the kernel (pthread_sigmask) for the whole
    bracket: CUTOFF (`signalled_before_cutoff`: collect every held signal
    via sigtimedwait, then one last sigpending() read) -> os.replace -> dir
    fsync -> dir close -> collect (absorb) every signal that arrived after
    the cutoff] -> stdout copy -> lock released.

    R6 P1-3: the cutoff is the last sigpending() read, immediately before
    os.replace. A signal that arrived (or is pending in the kernel) before
    it fails the verdict: the staged temp is discarded and the FAIL report
    with `cancelled` is published instead, exit 128 + signum. A signal that
    arrives after it -- during os.replace, the dir fsync or close -- belongs
    to the committed section: it is only recorded, `dest` is never
    republished, so it exposes exactly one verdict, and the exit status
    matches it (PASS stays exit 0).

    The report file is published BEFORE stdout, and its `exit_code` is the
    return value. A failure before os.replace leaves `dest` untouched (temp
    removed); a dir fsync / close OSError after it retracts the committed
    file through the pinned parent (`ReportFile.retract`). Either way stdout
    says FAIL with the publication error and `publication_recovery`, and the
    exit status is 1."""
    pub_error: str | None = None
    committed: ReportFile | None = None
    for attempt in range(PUBLISH_ATTEMPTS):
        last = attempt == PUBLISH_ATTEMPTS - 1
        seen = _snapshot_verdict(report)
        if not report_out:
            with blocked_signals():
                if signalled_before_cutoff(seen) and not last:
                    continue
                SIGNALS.absorb()  # commit point: stdout carries this verdict
                collect_held_signals()
            break
        pub: ReportFile | None = None
        try:
            pub = ReportFile(report_out)
            pub.write_temp(_encode(report).encode("utf-8"))
            pub.lock()  # R6 P1-2: held from before the cutoff until the last retraction step
            with blocked_signals():
                if signalled_before_cutoff(seen) and not last:  # R6 P1-3: THE cutoff
                    pub.abort()  # R4 P1-8: a pre-commit signal never renames this verdict into place
                    continue
                pub.commit()
                committed = pub
                SIGNALS.absorb()  # R5 P1-1: committed; later signals are recorded only, never republished
                pub.sync()
                pub.close()
                collect_held_signals()  # R6 P1-3: absorb (sigtimedwait) what arrived after the cutoff
            break
        except Exception as exc:  # noqa: BLE001 - publication failed: never exit 0
            if pub is not None and pub is not committed:
                pub.abort()
            pub_error = f"{type(exc).__name__}: {exc}"
            break
    if pub_error is not None:
        report["publication_error"] = pub_error  # R4 P1-9: FAIL on stdout, exit 1
        _snapshot_verdict(report)
        SIGNALS.absorb()
        recovery: dict[str, Any] = {"committed": False, "retracted": False, "action": None, "error": None}
        if committed is not None:
            recovery = committed.retract(lambda rec: _encode({**report, "publication_recovery": rec}).encode("utf-8"))
        report["publication_recovery"] = recovery  # R5 P1-2: machine-readable, on stdout too
        with contextlib.suppress(Exception):
            log(f"FAIL: could not publish report to {report_out}: {pub_error}; recovery: {recovery}")
    if committed is not None:
        with contextlib.suppress(OSError):
            committed.close()  # no-op unless the dir fsync failed before the close
        committed.release()
    emit_stdout(_encode(report))
    with contextlib.suppress(Exception):
        log(f"verdict={report['verdict']} passed={report['passed']} counts_for_gate={report['counts_for_gate']}")
    return int(report["exit_code"])


def main(argv: list[str] | None = None, *, restore_signals: bool = True) -> int:
    """`restore_signals=False` (the CLI) keeps the guard installed until the
    process exits, so a signal after publication can never turn a published
    verdict into a different exit status. The shield is armed BEFORE the
    handlers go live and only the run itself is cancellable, so no signal
    can ever skip finalization + publication."""
    args = parse_args(argv)
    try:
        validate_cli_args(args)
    except UsageError as exc:
        log(f"FAIL: {exc}")
        return 2
    versions = load_versions()
    report: dict[str, Any] | None = None
    with SIGNALS.shielded():  # R4 P1-3/P1-8: armed before the handlers go live
        SIGNALS.install()  # both modes: SIGTERM / SIGINT unwind into teardown
        try:
            try:
                with SIGNALS.cancellable("shield"):
                    if args.node_local:
                        report = run_node_local(args, versions)
                    else:
                        report = run_gate(KubectlApi(args.kubectl, args.kubeconfig), args, versions)
                        report["mode"] = "kubeconfig"
            except Cancelled as exc:  # outside the run's own try/finally
                if report is None:
                    report = {"gate": GATE, "criteria": {}, "error": f"Cancelled: {exc}"}
                else:
                    report.setdefault("error", f"Cancelled: {exc}")
            return finalize_and_publish(report, args.report_out)
        finally:
            SIGNALS.absorb()
            if restore_signals:
                SIGNALS.restore()


if __name__ == "__main__":
    try:
        raise SystemExit(main(restore_signals=False))
    except VerificationError as exc:
        log(f"FAIL: {exc}")
        raise SystemExit(1)
