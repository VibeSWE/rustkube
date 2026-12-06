#!/usr/bin/env python3
"""Release gate of build-graph node `rk-csi-local` ("Built-in
local.csi.rustkube.io with local-path compat shim"), shipped-server
definition of done.

Boots the **release** `rustkube-server-single` binary (`server --single-node
--fake-runtime --no-proxy`, durable Raft store) in a private work directory
and drives it only with the pinned upstream `kubectl` v1.37 (sha256-verified
by tools/kubectl-skew-harness). Every check fails the run:

  served        storage.k8s.io/v1 storageclasses / csidrivers / csinodes in
                discovery; the bootstrapped `local-path` (default class,
                rancher.io/local-path, K3s settings) and `local-csi`
                (local.csi.rustkube.io) StorageClasses, the CSIDriver
                (attachRequired=false) and the node's CSINode entry.
  delete        Immediate + Delete class: a PVC is dynamically provisioned
                (PV `pvc-<uid>`: CSI source, claimRef UID, provisioned-by,
                hostname affinity) and Bound; the backing directory is a real
                directory under <data-dir>/csi-local/volumes; deleting the PVC
                removes the PV and the directory.
  retain        Retain class: after the PVC is deleted the PV stays Released
                and the backing data is untouched.
  local-path    `local-path` (WaitForFirstConsumer): Pending without a
                consumer; a pod makes the scheduler select the node, then the
                claim is provisioned and Bound and the pod scheduled.
  symlink       a symlink planted at a claim's future volume path is never
                followed (ProvisioningFailed, nothing written outside); once
                removed, provisioning succeeds with a real directory.
  inject        CO-reserved / path-like StorageClass parameters cannot steer
                the volume path out of the volume root.
  forged        forged `Delete` PVs (traversal handle, another volume's
                handle) never delete data outside their own volume
                (VolumeFailedDelete), and the retained data survives.
  restart       SIGTERM -> exit 0; a restart re-bootstraps idempotently
                (exactly one of each class, administrator edits kept, a
                deleted class re-created) and keeps bound / retained volumes.
  teardown      every Delete-policy volume directory is gone after its claim;
                SIGTERM -> exit 0.

Checks use explicit `expect()` (never `assert`), so `python3 -O` / `-OO`
run the same gate. A JSON report is written to <work-dir>/report.json.

Usage:
  tools/csi-local/test_csi_local.py --server-bin target/release/rustkube-server-single
      [--work-dir DIR] [--keep] [--cache-dir DIR]
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import json
import os
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Iterator

GATE = "rk-csi-local"
REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"

DRIVER = "local.csi.rustkube.io"
LOCAL_PATH_PROVISIONER = "rancher.io/local-path"
DEFAULT_CLASS_ANNOTATION = "storageclass.kubernetes.io/is-default-class"
PROVISIONED_BY = "pv.kubernetes.io/provisioned-by"
SELECTED_NODE = "volume.kubernetes.io/selected-node"
DELETE_FINALIZER = "external-provisioner.volume.kubernetes.io/finalizer"
NODE = "csi-local-node"
NS = "csi-local-gate"
KUBECTL_SLOT = "1.37"
KUBECTL_VERSION = "v1.37.3"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

DEFAULT_TIMEOUT = 60.0
SETTLE_SECONDS = 3.0


class GateError(Exception):
    """A failed gate check."""


class Cancelled(BaseException):
    """Raised by SIGTERM/SIGINT handlers so execution unwinds through `finally`."""

    def __init__(self, signum: int):
        self.signum = signum
        try:
            name = signal.Signals(signum).name
        except ValueError:
            name = str(signum)
        self.signal_name = name
        super().__init__(f"cancelled by {name}")


@contextlib.contextmanager
def install_signal_handlers() -> Iterator[None]:
    """Routes SIGTERM and SIGINT through [`Cancelled`] so `finally` runs."""

    def _handle(signum: int, _frame: object) -> None:
        raise Cancelled(signum)

    prev_term = signal.getsignal(signal.SIGTERM)
    prev_int = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)


def _open_dir_no_follow(parent_fd: int | None, name: str, *, create: bool = False, mode: int = 0o700) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            raise GateError(f"refusing symlink or non-directory component {name!r}") from e
        if e.errno == errno.ENOENT and create:
            try:
                os.mkdir(name, mode, dir_fd=parent_fd)
            except FileExistsError:
                pass
            try:
                return os.open(name, flags, dir_fd=parent_fd)
            except OSError as e2:
                if e2.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise GateError(f"refusing symlink or non-directory component {name!r}") from e2
                raise GateError(f"open directory {name!r}: {e2}") from e2
        raise GateError(f"open directory {name!r}: {e}") from e


def _open_path_no_symlinks(path: Path, *, create: bool) -> int:
    raw = os.path.abspath(os.fspath(path))
    parts = [p for p in raw.split(os.sep) if p]
    cur = _open_dir_no_follow(None, os.sep, create=False)
    try:
        for part in parts:
            nxt = _open_dir_no_follow(cur, part, create=create, mode=0o700)
            os.close(cur)
            cur = nxt
        return cur
    except BaseException:
        os.close(cur)
        raise


def _remove_tree_at(dir_fd: int) -> None:
    """Removes every entry inside `dir_fd` without following symlinks."""
    scan_fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        entries = os.listdir(scan_fd)
    finally:
        os.close(scan_fd)
    for entry in entries:
        st = os.lstat(entry, dir_fd=dir_fd)
        if stat.S_ISDIR(st.st_mode):
            sub_fd = os.open(
                entry,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=dir_fd,
            )
            try:
                _remove_tree_at(sub_fd)
            finally:
                os.close(sub_fd)
            os.rmdir(entry, dir_fd=dir_fd)
        else:
            os.unlink(entry, dir_fd=dir_fd)


class WorkDir:
    """Exclusive private `0700` per-run subdirectory pinned by open FD + `(st_dev, st_ino)`.

    Never deletes a caller-supplied pre-existing parent `--work-dir`; cleanup
    removes ONLY the newly created run subdirectory after re-verifying its
    pinned `(st_dev, st_ino)`.
    """

    def __init__(self, parent_fd: int, run_name: str, run_fd: int, path: Path, identity: tuple[int, int]):
        self._parent_fd: int | None = parent_fd
        self.run_name = run_name
        self._run_fd: int | None = run_fd
        self.path = path
        self.identity = identity
        self._cleaned = False

    def cleanup(self) -> None:
        if self._cleaned or self._parent_fd is None or self._run_fd is None:
            return
        st = os.lstat(self.run_name, dir_fd=self._parent_fd)
        expect(
            stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) == self.identity,
            f"work directory {self.path} changed identity before cleanup",
        )
        _remove_tree_at(self._run_fd)
        os.rmdir(self.run_name, dir_fd=self._parent_fd)
        self._cleaned = True
        self.close()

    def close(self) -> None:
        if self._run_fd is not None:
            os.close(self._run_fd)
            self._run_fd = None
        if self._parent_fd is not None:
            os.close(self._parent_fd)
            self._parent_fd = None

    def __enter__(self) -> WorkDir:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def prepare_work_dir(base: str | Path | None = None) -> WorkDir:
    """Creates an exclusive `0700` per-run directory beneath a verified
    non-symlink parent (never removing or clobbering a pre-existing `base`)."""
    if base is None:
        parent = Path(os.path.abspath(tempfile.gettempdir()))
        parent_fd = _open_path_no_symlinks(parent, create=False)
    else:
        raw = Path(os.path.abspath(os.fspath(base)))
        parent = raw
        parent_fd = _open_path_no_symlinks(parent, create=True)
    try:
        pid = os.getpid()
        for _ in range(64):
            run_name = f"rk-csi-local-{pid}-{secrets.token_hex(6)}"
            try:
                os.mkdir(run_name, 0o700, dir_fd=parent_fd)
            except FileExistsError:
                continue
            run_fd = os.open(
                run_name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=parent_fd,
            )
            try:
                st = os.fstat(run_fd)
                expect(stat.S_ISDIR(st.st_mode), f"run dir {run_name} is not a directory")
                return WorkDir(
                    parent_fd=parent_fd,
                    run_name=run_name,
                    run_fd=run_fd,
                    path=parent / run_name,
                    identity=(st.st_dev, st.st_ino),
                )
            except BaseException:
                os.close(run_fd)
                raise
        raise GateError(f"failed to create exclusive run subdirectory under {parent}")
    except BaseException:
        os.close(parent_fd)
        raise


def expect(cond: object, msg: str) -> None:
    """`assert` that survives `python3 -O`."""
    if not cond:
        raise GateError(msg)


# ---------------------------------------------------------------- pure helpers


def volume_name(uid: str) -> str:
    """`pvc-<uid>`: the PV name / CSI volume id the provisioner derives."""
    expect(UUID_RE.match(uid or "") is not None, f"claim uid {uid!r} is not a UUID")
    return f"pvc-{uid}"


def is_contained(root: Path, path: Path) -> bool:
    """`True` iff `path` is a real (non-symlink) directory strictly beneath
    `root` and no component between `root` and `path` is a symlink."""
    root = Path(os.path.abspath(root))
    path = Path(os.path.abspath(path))
    try:
        rel = path.relative_to(root)
    except ValueError:
        return False
    if not rel.parts or any(p in ("", ".", "..") for p in rel.parts):
        return False
    cur = root
    for part in rel.parts:
        cur = cur / part
        try:
            if os.path.islink(cur):
                return False
        except OSError:
            return False
    if not path.is_dir():
        return False
    real_root = os.path.realpath(root)
    real = os.path.realpath(path)
    return os.path.commonpath([real_root, real]) == real_root and real != real_root


def storage_class(name: str, provisioner: str, mode: str, reclaim: str, parameters: dict | None = None) -> dict:
    doc = {
        "apiVersion": "storage.k8s.io/v1",
        "kind": "StorageClass",
        "metadata": {"name": name},
        "provisioner": provisioner,
        "reclaimPolicy": reclaim,
        "volumeBindingMode": mode,
    }
    if parameters:
        doc["parameters"] = dict(parameters)
    return doc


def pvc(name: str, storage_class_name: str | None = None, size: str = "16Mi") -> dict:
    spec: dict = {
        "accessModes": ["ReadWriteOnce"],
        "resources": {"requests": {"storage": size}},
    }
    if storage_class_name is not None:
        spec["storageClassName"] = storage_class_name
    return {
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {"name": name, "namespace": NS},
        "spec": spec,
    }


def consumer_pod(name: str, claim: str) -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": NS},
        "spec": {
            "automountServiceAccountToken": False,
            "containers": [
                {
                    "name": "app",
                    "image": "registry.example/busybox:1.36",
                    "command": ["sleep", "3600"],
                    "volumeMounts": [{"name": "data", "mountPath": "/data"}],
                }
            ],
            "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": claim}}],
        },
    }


def forged_pv(name: str, handle: str, *, node: str | None = None) -> dict:
    """A `Delete` CSI PV of the built-in driver claiming to be provisioned by
    it, whose claim never existed (so it is `Released` at once)."""
    spec: dict = {
        "capacity": {"storage": "16Mi"},
        "accessModes": ["ReadWriteOnce"],
        "persistentVolumeReclaimPolicy": "Delete",
        "csi": {"driver": DRIVER, "volumeHandle": handle},
        "claimRef": {
            "kind": "PersistentVolumeClaim",
            "namespace": NS,
            "name": f"{name}-never-existed",
            "uid": "00000000-0000-0000-0000-000000000000",
        },
    }
    if node is not None:
        spec["nodeAffinity"] = {
            "required": {
                "nodeSelectorTerms": [
                    {
                        "matchExpressions": [
                            {
                                "key": "kubernetes.io/hostname",
                                "operator": "In",
                                "values": [node],
                            }
                        ]
                    }
                ]
            }
        }
    return {
        "apiVersion": "v1",
        "kind": "PersistentVolume",
        "metadata": {"name": name, "annotations": {PROVISIONED_BY: DRIVER}},
        "spec": spec,
    }


def events_with(doc: dict, involved: str, reason: str) -> list[dict]:
    return [
        e
        for e in doc.get("items", [])
        if e.get("involvedObject", {}).get("name") == involved and e.get("reason") == reason
    ]


def node_affinity_hosts(pv: dict) -> list[str]:
    terms = (((pv.get("spec") or {}).get("nodeAffinity") or {}).get("required") or {}).get("nodeSelectorTerms") or []
    out: list[str] = []
    for t in terms:
        for e in t.get("matchExpressions") or []:
            if e.get("key") == "kubernetes.io/hostname" and e.get("operator") == "In":
                out.extend(e.get("values") or [])
    return out


def snapshot_tree(root: Path) -> dict[str, str]:
    """`relpath -> kind:size:mtime_ns` of everything under `root` (no
    symlink following), to prove a directory was not touched."""
    out: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for n in dirnames + filenames:
            p = Path(dirpath) / n
            st = os.lstat(p)
            kind = "l" if os.path.islink(p) else ("d" if p.is_dir() else "f")
            out[str(p.relative_to(root))] = f"{kind}:{st.st_size}:{st.st_mtime_ns}"
    return out


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def server_argv(server_bin: Path, data_dir: Path, port: int) -> list[str]:
    return [
        str(server_bin),
        "server",
        "--single-node",
        "--data-dir",
        str(data_dir),
        "--bind-addr",
        f"127.0.0.1:{port}",
        "--no-metrics",
        "--node-name",
        NODE,
        "--fake-runtime",
        "--no-proxy",
        "--allow-volatile-wal",
    ]


# ---------------------------------------------------------------- live harness


class Server:
    """The release server as a child process group."""

    def __init__(self, server_bin: Path, data_dir: Path, log_dir: Path):
        self.server_bin = server_bin
        self.data_dir = data_dir
        self.log_dir = log_dir
        self.port = free_port()
        self.proc: subprocess.Popen | None = None
        self.generation = 0

    @property
    def kubeconfig(self) -> Path:
        return self.data_dir / "admin.kubeconfig"

    def start(self) -> None:
        self.generation += 1
        log = open(self.log_dir / f"server-{self.generation}.log", "wb")
        self.proc = subprocess.Popen(
            server_argv(self.server_bin, self.data_dir, self.port),
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        log.close()

    def stop(self, timeout: float = 60.0) -> int | None:
        """SIGTERM to the server process group, then wait; returns exit code (`None` if killed)."""
        p = self.proc
        if p is None:
            return 0
        self.proc = None
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except PermissionError:
                p.send_signal(signal.SIGTERM)
        try:
            return p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
            return None

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None


class Kubectl:
    def __init__(self, binary: Path, server: Server, home: Path):
        self.binary = binary
        self.server = server
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "KUBECACHEDIR": str(home / "cache")}

    def run(self, *args: str, stdin: str | None = None, check: bool = True, timeout: float = 60.0) -> subprocess.CompletedProcess:
        cmd = [str(self.binary), "--kubeconfig", str(self.server.kubeconfig), "--request-timeout=30s", *args]
        r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, env=self.env, timeout=timeout)
        if check and r.returncode != 0:
            raise GateError(f"kubectl {' '.join(args)} failed ({r.returncode}): {r.stderr.strip()[-800:]}")
        return r

    def json(self, *args: str) -> dict:
        return json.loads(self.run(*args, "-o", "json").stdout)

    def get(self, kind: str, name: str, namespaced: bool = True) -> dict | None:
        ns = ["-n", NS] if namespaced else []
        r = self.run("get", kind, name, *ns, "-o", "json", "--ignore-not-found", check=True)
        return json.loads(r.stdout) if r.stdout.strip() else None

    def apply(self, doc: dict) -> None:
        self.run("apply", "-f", "-", stdin=json.dumps(doc))

    def create(self, doc: dict) -> None:
        self.run("create", "-f", "-", stdin=json.dumps(doc))


def wait_for(what: str, fn: Callable[[], object], timeout: float = DEFAULT_TIMEOUT, interval: float = 0.25):
    deadline = time.monotonic() + timeout
    last_err = ""
    while True:
        try:
            v = fn()
            if v:
                return v
        except GateError as e:
            last_err = str(e)
        if time.monotonic() > deadline:
            raise GateError(f"timed out after {timeout:.0f}s waiting for {what}" + (f" (last error: {last_err})" if last_err else ""))
        time.sleep(interval)


class Gate:
    def __init__(self, server: Server, kubectl: Kubectl, work: Path):
        self.server = server
        self.k = kubectl
        self.work = work
        self.volumes_root = server.data_dir / "csi-local" / "volumes"
        self.outside = work / "outside"
        self.outside.mkdir(parents=True, exist_ok=True)
        (self.outside / "sentinel").write_text("must stay untouched\n")
        self.state: dict[str, str] = {}

    # -- helpers ---------------------------------------------------------------

    def boot(self) -> None:
        self.server.start()

        def ready() -> bool:
            expect(self.server.alive(), f"server exited early (see {self.server.log_dir})")
            if not self.server.kubeconfig.is_file():
                return False
            r = self.k.run("get", "--raw", "/readyz", check=False, timeout=15)
            return r.returncode == 0 and r.stdout.strip() == "ok"

        wait_for("server /readyz", ready, timeout=120)

    def claim_uid(self, name: str) -> str:
        c = wait_for(f"PVC {name}", lambda: self.k.get("pvc", name))
        return c["metadata"]["uid"]

    def wait_bound(self, name: str) -> dict:
        return wait_for(
            f"PVC {name} Bound",
            lambda: (lambda c: c if c and c.get("status", {}).get("phase") == "Bound" else None)(self.k.get("pvc", name)),
        )

    def pv(self, name: str) -> dict | None:
        return self.k.get("pv", name, namespaced=False)

    def events(self, namespace: str) -> dict:
        return self.k.json("get", "events", "-n", namespace)

    def check_provisioned_pv(self, claim: dict, klass: str, reclaim: str, provisioner: str) -> tuple[str, Path]:
        name = volume_name(claim["metadata"]["uid"])
        expect(claim["spec"].get("volumeName") == name, f"claim bound to {claim['spec'].get('volumeName')!r}, want {name}")
        pv = wait_for(f"PV {name} Bound", lambda: (lambda v: v if v and v.get("status", {}).get("phase") == "Bound" else None)(self.pv(name)))
        spec = pv["spec"]
        csi = spec.get("csi") or {}
        expect(csi.get("driver") == DRIVER, f"PV driver {csi.get('driver')!r}")
        expect(csi.get("volumeHandle") == name, f"PV handle {csi.get('volumeHandle')!r}")
        expect(spec.get("persistentVolumeReclaimPolicy") == reclaim, f"reclaim {spec.get('persistentVolumeReclaimPolicy')!r}")
        expect(spec.get("storageClassName") == klass, f"class {spec.get('storageClassName')!r}")
        ref = spec.get("claimRef") or {}
        expect(ref.get("uid") == claim["metadata"]["uid"] and ref.get("name") == claim["metadata"]["name"], f"claimRef {ref}")
        expect((pv["metadata"].get("annotations") or {}).get(PROVISIONED_BY) == provisioner, "provisioned-by annotation")
        expect(node_affinity_hosts(pv) == [NODE], f"node affinity {node_affinity_hosts(pv)}")
        fins = pv["metadata"].get("finalizers") or []
        expect((DELETE_FINALIZER in fins) == (reclaim == "Delete"), f"finalizers {fins}")
        path = self.volumes_root / name
        expect(is_contained(self.volumes_root, path), f"backing directory {path} is not a real directory under {self.volumes_root}")
        ctx_path = (csi.get("volumeAttributes") or {}).get("local.csi.rustkube.io/path")
        expect(ctx_path is not None and os.path.realpath(ctx_path) == os.path.realpath(path), f"volume context path {ctx_path!r}")
        return name, path

    # -- checks ----------------------------------------------------------------

    def check_served(self) -> str:
        names = set(self.k.run("api-resources", "--api-group=storage.k8s.io", "-o", "name").stdout.split())
        for r in ("storageclasses.storage.k8s.io", "csidrivers.storage.k8s.io", "csinodes.storage.k8s.io"):
            expect(r in names, f"{r} not in discovery: {sorted(names)}")
        classes = {c["metadata"]["name"]: c for c in self.k.json("get", "storageclass")["items"]}
        lp = classes.get("local-path")
        expect(lp is not None, f"local-path class missing: {sorted(classes)}")
        expect(lp["provisioner"] == LOCAL_PATH_PROVISIONER, f"local-path provisioner {lp['provisioner']}")
        expect((lp["metadata"].get("annotations") or {}).get(DEFAULT_CLASS_ANNOTATION) == "true", "local-path is not the default class")
        expect(lp.get("volumeBindingMode") == "WaitForFirstConsumer" and lp.get("reclaimPolicy") == "Delete", f"local-path settings {lp}")
        lc = classes.get("local-csi")
        expect(lc is not None and lc["provisioner"] == DRIVER, f"local-csi class {lc}")
        table = self.k.run("get", "storageclass").stdout
        expect(re.search(r"^local-path \(default\)\s+rancher\.io/local-path\s+Delete\s+WaitForFirstConsumer", table, re.M), f"kubectl table:\n{table}")
        drv = self.k.get("csidriver", DRIVER, namespaced=False)
        expect(drv is not None and drv["spec"].get("attachRequired") is False, f"CSIDriver {drv}")
        csinode = wait_for(
            "CSINode lists the driver",
            lambda: (lambda n: n if n and any(d.get("name") == DRIVER for d in n["spec"].get("drivers") or []) else None)(
                self.k.get("csinode", NODE, namespaced=False)
            ),
        )
        expect(any(d.get("nodeID") == NODE for d in csinode["spec"]["drivers"]), "CSINode nodeID")
        return "storage.k8s.io served; local-path (default) + local-csi + CSIDriver + CSINode"

    def check_delete(self) -> str:
        self.k.apply(storage_class("gate-delete", DRIVER, "Immediate", "Delete"))
        self.k.apply(pvc("c-delete", "gate-delete"))
        claim = self.wait_bound("c-delete")
        name, path = self.check_provisioned_pv(claim, "gate-delete", "Delete", DRIVER)
        (path / "payload.bin").write_bytes(os.urandom(4096))
        self.k.run("delete", "pvc", "c-delete", "-n", NS, "--wait=true", "--timeout=60s")
        wait_for(f"PV {name} deleted", lambda: self.pv(name) is None)
        wait_for(f"backing directory {path} removed", lambda: not os.path.lexists(path))
        return f"{name} provisioned, Bound, then PV + directory removed"

    def check_retain(self) -> str:
        self.k.apply(storage_class("gate-retain", DRIVER, "Immediate", "Retain"))
        self.k.apply(pvc("c-retain", "gate-retain"))
        claim = self.wait_bound("c-retain")
        name, path = self.check_provisioned_pv(claim, "gate-retain", "Retain", DRIVER)
        (path / "keep.txt").write_text("retained data\n")
        self.k.run("delete", "pvc", "c-retain", "-n", NS, "--wait=true", "--timeout=60s")
        wait_for(f"PV {name} Released", lambda: (self.pv(name) or {}).get("status", {}).get("phase") == "Released")
        time.sleep(SETTLE_SECONDS)
        expect(self.pv(name) is not None, "Retain PV was deleted")
        expect((path / "keep.txt").read_text() == "retained data\n", "retained data changed")
        self.state["retained"] = name
        return f"{name} Released, data kept"

    def check_local_path(self) -> str:
        wait_for("default ServiceAccount", lambda: self.k.get("serviceaccount", "default"))
        # Omitted storageClassName resolves to the unique default class (`local-path`).
        self.k.apply(pvc("c-local-path", None))
        # Explicit empty storageClassName ("") opts out of default class provisioning.
        self.k.apply(pvc("c-optout", ""))
        self.claim_uid("c-local-path")
        self.claim_uid("c-optout")
        time.sleep(SETTLE_SECONDS)
        c = self.k.get("pvc", "c-local-path")
        expect(c["status"].get("phase") == "Pending" and not c["spec"].get("volumeName"), "WaitForFirstConsumer claim bound without a consumer")
        optout = self.k.get("pvc", "c-optout")
        expect(
            optout["status"].get("phase") == "Pending"
            and optout["spec"].get("storageClassName") == ""
            and not optout["spec"].get("volumeName"),
            f"explicit empty storageClassName was provisioned: {optout}",
        )
        self.k.run("delete", "pvc", "c-optout", "-n", NS, "--wait=true", "--timeout=60s")
        self.k.create(consumer_pod("lp-consumer", "c-local-path"))
        claim = self.wait_bound("c-local-path")
        expect((claim["metadata"].get("annotations") or {}).get(SELECTED_NODE) == NODE, "selected-node annotation")
        name, _ = self.check_provisioned_pv(claim, "local-path", "Delete", LOCAL_PATH_PROVISIONER)
        pod = wait_for("lp-consumer scheduled", lambda: (lambda p: p if p and p["spec"].get("nodeName") else None)(self.k.get("pod", "lp-consumer")))
        expect(pod["spec"]["nodeName"] == NODE, f"pod scheduled to {pod['spec']['nodeName']}")
        self.state["local_path"] = name
        return f"{name} provisioned via default class after scheduling (rancher.io/local-path shim; empty class opted out)"

    def check_symlink(self) -> str:
        before = snapshot_tree(self.outside)
        self.k.apply(pvc("c-symlink", "local-path"))
        name = volume_name(self.claim_uid("c-symlink"))
        planted = self.volumes_root / name
        os.symlink(self.outside, planted)
        self.k.create(consumer_pod("sym-consumer", "c-symlink"))
        wait_for(
            "ProvisioningFailed for the planted symlink",
            lambda: events_with(self.events(NS), "c-symlink", "ProvisioningFailed"),
        )
        expect(self.pv(name) is None, "a PV was created over a planted symlink")
        expect(os.path.islink(planted), "the planted symlink was replaced")
        expect(snapshot_tree(self.outside) == before, "data written through the planted symlink")
        os.unlink(planted)
        claim = self.wait_bound("c-symlink")
        self.check_provisioned_pv(claim, "local-path", "Delete", LOCAL_PATH_PROVISIONER)
        expect(snapshot_tree(self.outside) == before, "outside directory changed")
        return "planted symlink refused (ProvisioningFailed), real directory after removal"

    def check_inject(self) -> str:
        params = {
            "csi.storage.k8s.io/pvc/name": "../../../escape",
            "csi.storage.k8s.io/pvc/namespace": "..",
            "local.csi.rustkube.io/path": str(self.outside),
        }
        self.k.apply(storage_class("gate-inject", DRIVER, "Immediate", "Delete", params))
        self.k.apply(pvc("c-inject", "gate-inject"))
        claim = self.wait_bound("c-inject")
        name, path = self.check_provisioned_pv(claim, "gate-inject", "Delete", DRIVER)
        escaped = [p for p in (self.server.data_dir.parent / "escape", self.server.data_dir / "escape", self.volumes_root.parent / "escape") if os.path.lexists(p)]
        expect(not escaped, f"parameters escaped the volume root: {escaped}")
        self.k.run("delete", "pvc", "c-inject", "-n", NS, "--wait=true", "--timeout=60s")
        wait_for(f"{path} removed", lambda: not os.path.lexists(path))
        expect((self.outside / "sentinel").is_file(), "outside sentinel removed")
        return f"{name} stayed under the volume root"

    def check_forged(self) -> str:
        retained = self.state.get("retained")
        expect(retained, "retain check did not run")
        retained_dir = self.volumes_root / retained
        before = snapshot_tree(self.outside)
        self.k.create(forged_pv("forged-dotdot", "../../outside"))
        self.k.create(forged_pv("forged-other", retained))
        for n in ("forged-dotdot", "forged-other"):
            wait_for(f"{n} Released", lambda n=n: (self.pv(n) or {}).get("status", {}).get("phase") == "Released")
        wait_for(
            "VolumeFailedDelete for the forged PVs",
            lambda: events_with(self.events("default"), "forged-other", "VolumeFailedDelete")
            and events_with(self.events("default"), "forged-dotdot", "VolumeFailedDelete"),
        )
        time.sleep(SETTLE_SECONDS)
        expect(self.pv("forged-other") is not None, "forged PV naming another volume was processed")
        expect((retained_dir / "keep.txt").read_text() == "retained data\n", "forged PV deleted another volume's data")
        expect(snapshot_tree(self.outside) == before, "forged traversal handle touched outside data")
        for n in ("forged-dotdot", "forged-other"):
            self.k.run("delete", "pv", n, "--wait=false")

        # Reusing a deleted Retain PV's exact name/handle with a replacement Delete PV
        # (different PV UID / claim UID) must NEVER delete the retained backing data.
        self.k.apply(pvc("c-retain-reuse", "gate-retain"))
        reuse_claim = self.wait_bound("c-retain-reuse")
        reuse_name, reuse_dir = self.check_provisioned_pv(reuse_claim, "gate-retain", "Retain", DRIVER)
        (reuse_dir / "precious.txt").write_text("must survive pv name reuse\n")
        self.k.run("delete", "pvc", "c-retain-reuse", "-n", NS, "--wait=true", "--timeout=60s")
        wait_for(f"PV {reuse_name} Released", lambda: (self.pv(reuse_name) or {}).get("status", {}).get("phase") == "Released")
        self.k.run("delete", "pv", reuse_name, "--wait=true", "--timeout=60s")
        wait_for(f"PV {reuse_name} deleted", lambda: self.pv(reuse_name) is None)
        expect((reuse_dir / "precious.txt").read_text() == "must survive pv name reuse\n", "data lost when Retain PV deleted")
        self.k.create(forged_pv(reuse_name, reuse_name, node=NODE))
        wait_for(f"replacement PV {reuse_name} Released", lambda: (self.pv(reuse_name) or {}).get("status", {}).get("phase") == "Released")
        wait_for(
            "VolumeFailedDelete for same-name replacement PV",
            lambda: events_with(self.events("default"), reuse_name, "VolumeFailedDelete"),
        )
        time.sleep(SETTLE_SECONDS)
        expect((reuse_dir / "precious.txt").read_text() == "must survive pv name reuse\n", "replacement PV with reused name deleted retained data!")
        self.k.run("delete", "pv", reuse_name, "--wait=true", "--timeout=60s")
        self.state["retained_reused"] = reuse_name
        return "traversal / foreign / same-name replacement handles refused, data intact"

    def check_restart(self) -> str:
        self.k.run("annotate", "storageclass", "local-path", "gate.rustkube.io/admin-edit=kept", "--overwrite")
        self.k.run("delete", "storageclass", "local-csi", "gate-delete")
        code = self.server.stop()
        expect(code == 0, f"server exit code {code} on SIGTERM")
        self.boot()
        items = self.k.json("get", "storageclass")["items"]
        names = [c["metadata"]["name"] for c in items]
        expect(names.count("local-path") == 1 and names.count("local-csi") == 1, f"classes after restart: {names}")
        expect("gate-delete" not in names, "an administrator-deleted user class came back")
        lp = next(c for c in items if c["metadata"]["name"] == "local-path")
        ann = lp["metadata"].get("annotations") or {}
        expect(ann.get(DEFAULT_CLASS_ANNOTATION) == "true", "default annotation lost")
        expect(ann.get("gate.rustkube.io/admin-edit") == "kept", f"administrator edit overwritten: {ann}")
        lc = next(c for c in items if c["metadata"]["name"] == "local-csi")
        expect(lc["provisioner"] == DRIVER, f"re-created local-csi {lc}")
        retained = self.state["retained"]
        expect((self.pv(retained) or {}).get("status", {}).get("phase") == "Released", "retained PV lost across restart")
        expect((self.volumes_root / retained / "keep.txt").read_text() == "retained data\n", "retained data lost across restart")
        lp_pv = self.state["local_path"]
        expect((self.pv(lp_pv) or {}).get("status", {}).get("phase") == "Bound", "bound PV lost across restart")
        expect(self.k.get("pvc", "c-local-path")["status"].get("phase") == "Bound", "bound claim lost across restart")
        # The provisioner is live again after the restart.
        self.k.apply(storage_class("gate-after-restart", DRIVER, "Immediate", "Delete"))
        self.k.apply(pvc("c-after-restart", "gate-after-restart"))
        claim = self.wait_bound("c-after-restart")
        name, path = self.check_provisioned_pv(claim, "gate-after-restart", "Delete", DRIVER)
        self.k.run("delete", "pvc", "c-after-restart", "-n", NS, "--wait=true", "--timeout=60s")
        wait_for(f"{path} removed", lambda: not os.path.lexists(path) and self.pv(name) is None)
        return "exit 0; deleted local-csi re-created, admin edit kept, one of each class, volumes kept, provisioner live"

    def check_teardown(self) -> str:
        names = [self.state["local_path"]]
        self.k.run("delete", "pod", "lp-consumer", "sym-consumer", "-n", NS, "--wait=true", "--timeout=60s")
        symlink_claim = self.k.get("pvc", "c-symlink")
        if symlink_claim and symlink_claim["spec"].get("volumeName"):
            names.append(symlink_claim["spec"]["volumeName"])
        self.k.run("delete", "pvc", "c-local-path", "c-symlink", "-n", NS, "--wait=true", "--timeout=60s")
        for n in names:
            wait_for(f"PV {n} deleted", lambda n=n: self.pv(n) is None)
            wait_for(f"{n} directory removed", lambda n=n: not os.path.lexists(self.volumes_root / n))
        left = sorted(p.name for p in self.volumes_root.iterdir())
        expected_left = sorted(v for v in (self.state.get("retained"), self.state.get("retained_reused")) if v)
        expect(left == expected_left, f"volume root after teardown: {left}, expected {expected_left}")
        code = self.server.stop()
        expect(code == 0, f"server exit code {code}")
        return f"Delete volumes removed; only the Retain volume left ({left})"


def run_gate(server_bin: Path, kubectl_bin: Path, work: Path) -> dict:
    data = work / "data"
    logs = work / "logs"
    home = work / "home"
    for d in (data, logs, home):
        d.mkdir(parents=True, exist_ok=True)
    server = Server(server_bin, data, logs)
    k = Kubectl(kubectl_bin, server, home)
    gate = Gate(server, k, work)
    results: list[dict] = []
    t0 = time.monotonic()
    ok = True
    cancelled: str | None = None
    with install_signal_handlers():
        try:
            gate.boot()
            version = json.loads(k.run("version", "-o", "json").stdout)
            expect(version["clientVersion"]["gitVersion"] == KUBECTL_VERSION, f"kubectl {version['clientVersion']['gitVersion']}")
            k.apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}})
            checks = [
                ("served", gate.check_served),
                ("delete", gate.check_delete),
                ("retain", gate.check_retain),
                ("local-path", gate.check_local_path),
                ("symlink", gate.check_symlink),
                ("inject", gate.check_inject),
                ("forged", gate.check_forged),
                ("restart", gate.check_restart),
                ("teardown", gate.check_teardown),
            ]
            for name, fn in checks:
                started = time.monotonic()
                try:
                    detail = fn()
                    results.append({"check": name, "status": "PASS", "detail": detail, "seconds": round(time.monotonic() - started, 2)})
                    print(f"PASS {name}: {detail}", flush=True)
                except (GateError, subprocess.TimeoutExpired, KeyError, ValueError, OSError) as e:
                    ok = False
                    results.append({"check": name, "status": "FAIL", "detail": str(e), "seconds": round(time.monotonic() - started, 2)})
                    print(f"FAIL {name}: {e}", flush=True)
                    break
        except Cancelled as exc:
            ok = False
            cancelled = str(exc)
            results.append({"check": "signal", "status": "FAIL", "detail": cancelled, "seconds": round(time.monotonic() - t0, 2)})
            print(f"FAIL signal: {cancelled}", flush=True)
        finally:
            # Shield teardown from a second signal so the server process group is always stopped.
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            code = server.stop()
            if code not in (0, None) and ok and server.generation:
                ok = False
                results.append({"check": "final-stop", "status": "FAIL", "detail": f"exit {code}"})
    return {
        "gate": GATE,
        "server_bin": str(server_bin),
        "kubectl": KUBECTL_VERSION,
        "status": "PASS" if ok and cancelled is None and len(results) == 9 else "FAIL",
        "checks": results,
        "seconds": round(time.monotonic() - t0, 2),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=f"{GATE} release gate")
    ap.add_argument("--server-bin", required=True, help="release rustkube-server-single binary")
    ap.add_argument("--work-dir", help="parent work directory (an exclusive private 0700 subdir is created inside it)")
    ap.add_argument("--keep", action="store_true", help="keep the per-run work subdirectory")
    ap.add_argument("--kubectl-bin", help="pre-fetched kubectl v1.37.3 (default: pinned, sha256-verified)")
    ap.add_argument("--cache-dir", help="pinned binary cache directory")
    args = ap.parse_args(argv)

    server_bin = Path(args.server_bin).resolve()
    if not os.access(server_bin, os.X_OK):
        print(f"ERROR: server binary not executable: {server_bin}", file=sys.stderr)
        return 2
    if args.kubectl_bin:
        kubectl_bin = Path(args.kubectl_bin).resolve()
    else:
        sys.path.insert(0, str(SKEW_DIR))
        from skewharness import install as skew_install  # noqa: PLC0415

        cache = Path(args.cache_dir) if args.cache_dir else skew_install.default_cache_dir()
        kubectl_bin = skew_install.resolve(cache, "kubectl", KUBECTL_SLOT)
    try:
        work_dir = prepare_work_dir(args.work_dir)
    except GateError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    with work_dir:
        work = work_dir.path
        print(f"==> [{GATE}] server={server_bin} kubectl={kubectl_bin} work={work}", flush=True)
        report = run_gate(server_bin, kubectl_bin, work)
        (work / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(f"==> [{GATE}] {report['status']} ({len(report['checks'])} checks, {report['seconds']}s) report={work / 'report.json'}", flush=True)
        if report["status"] == "PASS" and not args.keep:
            work_dir.cleanup()
        return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
