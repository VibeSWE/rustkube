#!/usr/bin/env python3
"""Offline unit + mutation tests for tools/seaweedfs-csi/test_seaweedfs_csi.py.

No network, no cluster, no root: a `FakeCluster` stands in for the API and
reacts to the harness's creates/deletes/patches like a working SeaweedFS CSI
install (VolumeAttachments, a filer holding the backing data, a renewing
Lease, host mountinfo), or a broken one per fault knob. `FakeNode` stands in
for the OS seams of --node-local mode (server process, cgroup, mounts,
/proc). Scenario checks raise AssertionError explicitly (never `assert`), so
the suite is meaningful under -O and -OO.

`TestMutations` re-executes mutated copies of the harness source and requires
every mutant to be killed by its scenario check (and the same check to pass
on the unmodified harness), so the verdict logic cannot silently go soft.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import copy
import dataclasses
import datetime
import errno
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from typing import Any, Callable
from unittest import mock

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
HARNESS = TOOLS_DIR / "test_seaweedfs_csi.py"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import test_seaweedfs_csi as mod  # noqa: E402

TOKEN = "0123456789"
NODE = "node-a"
RUSTKUBE_VERSION = {"gitVersion": "v1.37.4", "gitCommit": "rustkube", "compiler": "rustc", "platform": "linux/amd64"}
CONTROL_VERSION = {"gitVersion": "v1.37.4", "gitCommit": "0123abc", "compiler": "gc", "platform": "linux/amd64"}
EPOCH = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
START = 1000.0


def expect(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def expect_raises(m: Any, fn: Callable[[], Any], needle: str = "") -> None:
    try:
        fn()
    except m.VerificationError as exc:
        expect(needle in str(exc), f"error {exc!r} lacks {needle!r}")
        return
    raise AssertionError("expected VerificationError")


class FakeClock:
    def __init__(self) -> None:
        self.t = START

    def __call__(self) -> float:
        return self.t

    def sleep(self, dt: float) -> None:
        self.t += max(float(dt), 0.001)


def stamp(seconds: float) -> str:
    return (EPOCH + datetime.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class FakeCluster:
    """In-memory API that behaves like RustKube + a working SeaweedFS CSI stack."""

    def __init__(
        self,
        m: Any,
        clock: FakeClock,
        *,
        version: dict[str, Any] | None = None,
        register: bool = True,
        node_id: str | None = None,
        duplicate_registration: bool = False,
        corrupt_read: bool = False,
        reclaim: bool = True,
        expand: bool = True,
        expand_pv_only: bool = False,
        provision_capacity: str | None = None,
        bind: bool = True,
        writer_fail: bool = False,
        fstype: str = "fuse.seaweedfs",
        reader_source: str | None = None,
        filer_write: bool = True,
        filer_retain: bool | str = False,
        filer_down: bool = False,
        filer_reset_on_reclaim: bool = False,
        filer_corrupt_sentinel: bool = False,
        erase_on_reader_delete: bool = False,
        attach: bool = True,
        detach: bool = True,
        detach_mode: str = "delete",
        host_unpublish: bool = True,
        lease_flip: str | None = None,
        lease_duration: int | None = 15,
        lease_renew_period: float = 2.0,
        lease_stale_after: float | None = None,
        lease_creep_rate: float | None = None,
        restart_bump: bool = False,
        restart_count_missing: bool = False,
        duplicate_restart_status: bool = False,
        patch_conflicts: int = 0,
        kubelet_root: str = "/var/lib/kubelet",
        hooks: dict[str, Callable[["FakeCluster"], None]] | None = None,
        delete_hooks: dict[str, Callable[["FakeCluster"], None]] | None = None,
        get_hooks: dict[str, Callable[["FakeCluster"], None]] | None = None,
    ) -> None:
        self.m = m
        self.clock = clock
        self.version = version or RUSTKUBE_VERSION
        self.register = register
        self.node_id = NODE if node_id is None else node_id
        self.duplicate_registration = duplicate_registration
        self.corrupt_read = corrupt_read
        self.reclaim = reclaim
        self.expand = expand
        self.expand_pv_only = expand_pv_only
        self.provision_capacity = provision_capacity
        self.bind = bind
        self.writer_fail = writer_fail
        self.fstype = fstype
        self.reader_source = reader_source
        self.filer_write = filer_write
        self.filer_retain = filer_retain
        self.filer_down = filer_down
        self.filer_reset_on_reclaim = filer_reset_on_reclaim
        self.filer_corrupt_sentinel = filer_corrupt_sentinel
        self.erase_on_reader_delete = erase_on_reader_delete
        self.list_override: dict[str, Any] = {}  # list path -> raw HTTP 200 body
        self.attach = attach
        self.detach = detach
        self.detach_mode = detach_mode
        self.host_unpublish = host_unpublish
        self.lease_flip = lease_flip
        self.lease_duration = lease_duration
        self.lease_renew_period = lease_renew_period
        self.lease_stale_after = lease_stale_after
        self.lease_creep_rate = lease_creep_rate
        self.restart_bump = restart_bump
        self.restart_count_missing = restart_count_missing
        self.duplicate_restart_status = duplicate_restart_status
        self.patch_conflicts = patch_conflicts
        self.kubelet_root = kubelet_root
        self.hooks = hooks or {}
        self.delete_hooks = delete_hooks or {}
        self.get_hooks = get_hooks or {}
        self.objs: dict[str, dict[str, Any]] = {}
        self.creates: list[str] = []
        self.created_objs: list[dict[str, Any]] = []
        self.deletes: list[str] = []
        self.delete_calls: list[tuple[str, str]] = []
        self.patches: list[dict[str, Any]] = []
        self.filer_files: dict[str, bytes] = {}
        self.filer_dirs: set[str] = set()
        self.host_mounts: dict[str, str] = {}  # pod uid -> host mount point
        self.pod_logs: dict[str, str] = {}
        self.fail_plan: list[list[Any]] = []  # [method, path regex, code, times(-1 = forever)]
        self.timeout_plan: list[list[Any]] = []  # [method, path regex, times(-1 = forever)]
        self.timeouts_seen: list[tuple[str, str, float | None]] = []
        self.csinode: dict[str, Any] = {
            "apiVersion": "storage.k8s.io/v1",
            "kind": "CSINode",
            "metadata": {"name": NODE, "uid": "csinode-uid"},
            "spec": {"drivers": []},
        }
        self.seq = 0
        self.rv = 100
        self.lease_reads = 0
        self.ctrl_pod_lists = 0

    # helpers --------------------------------------------------------------
    def _uid(self) -> str:
        self.seq += 1
        return f"uid-{self.seq:04d}"

    def _bump(self, o: dict[str, Any]) -> None:
        self.rv += 1
        o["metadata"]["resourceVersion"] = str(self.rv)

    def path_of(self, obj: dict[str, Any]) -> str:
        meta = obj["metadata"]
        return self.m.object_path(obj["kind"], meta["name"], meta.get("namespace"))

    def put_foreign(self, obj: dict[str, Any]) -> str:
        o = copy.deepcopy(obj)
        o["metadata"]["uid"] = self._uid()
        self._bump(o)
        path = self.path_of(o)
        self.objs[path] = o
        return path

    def swap_foreign(self, path: str) -> None:
        """Same name, different object (new uid, no run labels)."""
        o = self.objs[path]
        o["metadata"]["uid"] = self._uid()
        o["metadata"]["labels"] = {"owner": "someone-else"}

    def replace_same_labels(self, path: str) -> None:
        """Same name AND same run labels, but a different object (new uid)."""
        self.objs[path]["metadata"]["uid"] = self._uid()

    def strip_token(self, path: str) -> None:
        """Same object (same uid) but the run token label is gone."""
        self.objs[path]["metadata"]["labels"].pop(self.m.RUN_TOKEN_LABEL, None)

    def token_objects(self) -> list[str]:
        return [
            p for p, o in self.objs.items()
            if (o.get("metadata", {}).get("labels") or {}).get(self.m.RUN_TOKEN_LABEL) == TOKEN
        ]

    def pvs(self) -> list[str]:
        return [p for p in self.objs if p.startswith("/api/v1/persistentvolumes/")]

    def _maybe_fail(self, method: str, path: str, timeout_s: float | None = None) -> None:
        for plan in self.timeout_plan:
            if plan[0] == method and re.search(plan[1], path) and plan[2] != 0:
                if plan[2] > 0:
                    plan[2] -= 1
                raise subprocess.TimeoutExpired(["kubectl", method, path], timeout_s or 45.0)
        for plan in self.fail_plan:
            if plan[0] == method and re.search(plan[1], path) and plan[3] != 0:
                if plan[3] > 0:
                    plan[3] -= 1
                raise self.m.ApiError(plan[2], "ServiceUnavailable", f"{method} {path}: injected")

    def host_mountinfo(self) -> bytes:
        lines = [b"22 1 0:21 / / rw,relatime shared:1 - btrfs /dev/sda1 rw"]
        for i, (_uid, mp) in enumerate(sorted(self.host_mounts.items())):
            lines.append(f"{900 + i} 22 0:{90 + i} / {mp} rw,relatime shared:9 - fuse.seaweedfs swfs rw".encode())
        return b"\n".join(lines) + b"\n"

    # API surface ------------------------------------------------------------
    def create(self, obj: dict[str, Any]) -> dict[str, Any]:
        self._maybe_fail("create", self.path_of(obj))
        o = copy.deepcopy(obj)
        path = self.path_of(o)
        if path in self.objs:
            raise self.m.ApiError(409, "AlreadyExists", f"{path} already exists")
        ns = o["metadata"].get("namespace")
        if ns and self.m.object_path("Namespace", ns) not in self.objs:
            raise self.m.ApiError(404, "NotFound", f"namespace {ns} not found")
        o["metadata"]["uid"] = self._uid()
        o["metadata"]["generation"] = 1
        self._bump(o)
        kind = o["kind"]
        name = o["metadata"]["name"]
        labels = o["metadata"].get("labels") or {}
        if kind == "Service":
            o["spec"]["clusterIP"] = f"10.96.0.{self.seq}"
        elif kind == "Deployment":
            o["status"] = {"observedGeneration": 1, "availableReplicas": 1, "updatedReplicas": 1}
            if name.endswith("-controller"):
                self._add_pod(ns, f"{name}-abc", {"app": name}, [("csi-provisioner", 0)])
                spec: dict[str, Any] = {"holderIdentity": f"{name}-abc", "leaseTransitions": 0}
                if self.lease_duration is not None:
                    spec["leaseDurationSeconds"] = self.lease_duration
                lease = {
                    "kind": "Lease",
                    "metadata": {"name": self.m.PROVISIONER_LEASE, "namespace": ns, "uid": self._uid()},
                    "spec": spec,
                }
                self.objs[self.m.object_path("Lease", self.m.PROVISIONER_LEASE, ns)] = lease
        elif kind == "DaemonSet":
            o["status"] = {"desiredNumberScheduled": 1, "numberReady": 1}
            if name.endswith("-node"):
                self._add_pod(ns, f"{name}-xyz", {"app": name}, [("csi-seaweedfs-plugin", 0)])
                if self.register:
                    entry = {"name": self.m.DRIVER_NAME, "nodeID": self.node_id}
                    drivers = [entry, dict(entry)] if self.duplicate_registration else [entry]
                    self.csinode["spec"]["drivers"] = drivers
        elif kind == "PersistentVolumeClaim":
            size = o["spec"]["resources"]["requests"]["storage"]
            cap = self.provision_capacity or size
            pv_name = f"pvc-{o['metadata']['uid']}"
            pv = {
                "kind": "PersistentVolume",
                "metadata": {
                    "name": pv_name,
                    "uid": self._uid(),
                    "resourceVersion": "1",
                    "annotations": {"pv.kubernetes.io/provisioned-by": self.m.DRIVER_NAME},
                },
                "spec": {
                    "capacity": {"storage": cap},
                    "csi": {"driver": self.m.DRIVER_NAME, "volumeHandle": pv_name},
                    "storageClassName": o["spec"]["storageClassName"],
                    "persistentVolumeReclaimPolicy": "Delete",
                    "claimRef": {"namespace": ns, "name": name, "uid": o["metadata"]["uid"]},
                },
                "status": {"phase": "Bound" if self.bind else "Available"},
            }
            self.objs[self.m.object_path("PersistentVolume", pv_name)] = pv
            self.filer_dirs.add(f"/buckets/{pv_name}")
            if self.bind:
                o["spec"]["volumeName"] = pv_name
                o["status"] = {"phase": "Bound", "capacity": {"storage": cap}}
            else:
                o["status"] = {"phase": "Pending"}
        elif kind == "Pod" and labels.get("rustkube.io/payload-role") == "filer-probe":
            self._run_filer_probe(o, path)
        elif kind == "Pod" and labels.get("rustkube.io/payload-role") == "filer-write":
            self._run_filer_write(o, path)
        elif kind == "Pod" and "rustkube.io/payload-role" in labels:
            self._run_payload_pod(o, path, labels["rustkube.io/payload-role"])
        self.objs[path] = o
        self.creates.append(path)
        created = copy.deepcopy(o)
        self.created_objs.append(copy.deepcopy(o))
        hook = self.hooks.get(kind)
        if hook is not None:
            hook(self)
        return created

    def _add_pod(self, ns: str, name: str, labels: dict[str, str], containers: list[tuple[str, int]]) -> None:
        self.objs[self.m.object_path("Pod", name, ns)] = {
            "kind": "Pod",
            "metadata": {"name": name, "namespace": ns, "uid": self._uid(), "labels": labels},
            "spec": {"nodeName": NODE},
            "status": {"phase": "Running", "containerStatuses": [{"name": c, "restartCount": r} for c, r in containers]},
        }

    def _va_path(self, pv_name: str) -> str:
        return self.m.object_path("VolumeAttachment", f"csi-{pv_name}-{NODE}")

    def _run_payload_pod(self, pod: dict[str, Any], path: str, role: str) -> None:
        ns = pod["metadata"]["namespace"]
        uid = pod["metadata"]["uid"]
        pod.setdefault("spec", {})["nodeName"] = NODE
        claim = next(v["persistentVolumeClaim"]["claimName"] for v in pod["spec"]["volumes"] if "persistentVolumeClaim" in v)
        pvc = self.objs[self.m.object_path("PersistentVolumeClaim", claim, ns)]
        pv_name = pvc["spec"]["volumeName"]
        if role == "writer" and self.writer_fail:
            pod["status"] = {"phase": "Failed", "containerStatuses": [{"name": role, "restartCount": 0, "state": {"terminated": {"exitCode": 1}}}]}
            self.pod_logs[path] = "cp: can't create '/data/payload.bin': Read-only file system\n"
            return
        file_key = f"/buckets/{pv_name}/{self.m.PAYLOAD_FILE}"
        if role == "writer":
            cm_name = next(v["configMap"]["name"] for v in pod["spec"]["volumes"] if "configMap" in v)
            cm = self.objs[self.m.object_path("ConfigMap", cm_name, ns)]
            data = base64.b64decode(cm["binaryData"][self.m.PAYLOAD_FILE])
            self.mounted_payload = data
            if self.filer_write:
                self.filer_files[file_key] = data
        data = self.filer_files.get(file_key, getattr(self, "mounted_payload", b""))
        if role == "reader" and self.corrupt_read and data:
            data = bytes([data[0] ^ 0xFF]) + data[1:]
        source = f"10.96.0.4:8888:/buckets/{pv_name}"
        if role == "reader" and self.reader_source:
            source = self.reader_source
        mountinfo = f"1234 99 0:77 / /data rw,relatime - {self.fstype} {source} rw,user_id=0,group_id=0"
        self.pod_logs[path] = (
            f"RK_SWFS_SHA256={hashlib.sha256(data).hexdigest()}\nRK_SWFS_SIZE={len(data)}\n"
            f"RK_SWFS_MOUNTINFO={mountinfo}\n{self.m.READY_MARKER}\n"
        )
        pod["status"] = {"phase": "Running", "containerStatuses": [{"name": role, "restartCount": 0, "state": {"running": {}}}]}
        self.objs[self._va_path(pv_name)] = {
            "kind": "VolumeAttachment",
            "metadata": {"name": f"csi-{pv_name}-{NODE}", "uid": self._uid()},
            "spec": {"attacher": self.m.DRIVER_NAME, "nodeName": NODE, "source": {"persistentVolumeName": pv_name}},
            "status": {"attached": self.attach},
        }
        self.host_mounts[uid] = f"{self.kubelet_root}/csi/pods/{uid}/volumes/kubernetes.io~csi/{pv_name}/mount"

    def _run_filer_probe(self, pod: dict[str, Any], path: str) -> None:
        urls = next(e["value"] for e in pod["spec"]["containers"][0]["env"] if e["name"] == "RK_SWFS_FILER_URLS").split()
        out = []
        for i, u in enumerate(urls):
            fpath = urllib.parse.urlparse(u).path
            if self.filer_down:
                out.append(f"RK_SWFS_FILER_{i}=none 1")
                continue
            if fpath.endswith("/"):
                body = b"<html>dir</html>" if fpath.rstrip("/") in self.filer_dirs else None
            else:
                body = self.filer_files.get(fpath)
            if body is None:
                out.append(f"RK_SWFS_FILER_{i}=404 1")
            else:
                out.append(f"RK_SWFS_FILER_{i}=200 0")
                out.append(f"RK_SWFS_FILER_SHA256_{i}={hashlib.sha256(body).hexdigest()}")
                out.append(f"RK_SWFS_FILER_SIZE_{i}={len(body)}")
        out.append(f"RK_SWFS_FILER_DONE={len(urls)}")
        self.pod_logs[path] = "\n".join(out) + "\n"
        name = self.m.FILER_PROBE_CONTAINER
        pod["status"] = {"phase": "Succeeded", "containerStatuses": [{"name": name, "restartCount": 0, "state": {"terminated": {"exitCode": 0}}}]}

    def _run_filer_write(self, pod: dict[str, Any], path: str) -> None:
        env = {e["name"]: e["value"] for e in pod["spec"]["containers"][0]["env"]}
        fpath = env["RK_SWFS_FILER_PATH"]
        data = env["RK_SWFS_FILER_DATA"].encode("ascii")
        if self.filer_down:
            out = ["RK_SWFS_FILER_0=none 1", "RK_SWFS_FILER_DONE=1"]
        else:
            self.filer_files[fpath] = data
            self.filer_dirs.add(fpath.rsplit("/", 1)[0])
            out = ["RK_SWFS_FILER_0=201 0", "RK_SWFS_FILER_DONE=1"]
        self.pod_logs[path] = "\n".join(out) + "\n"
        name = self.m.FILER_WRITE_CONTAINER
        pod["status"] = {"phase": "Succeeded", "containerStatuses": [{"name": name, "restartCount": 0, "state": {"terminated": {"exitCode": 0}}}]}

    def _list(self, base: str) -> list[dict[str, Any]] | None:
        for kind, (prefix, plural, namespaced) in self.m.KINDS.items():
            if base == f"{prefix}/{plural}":
                return [copy.deepcopy(o) for o in self.objs.values() if o.get("kind") == kind]
            if namespaced and base.startswith(f"{prefix}/namespaces/") and base.endswith(f"/{plural}"):
                ns = base[len(f"{prefix}/namespaces/") : -len(f"/{plural}")]
                return [
                    copy.deepcopy(o) for o in self.objs.values()
                    if o.get("kind") == kind and o["metadata"].get("namespace") == ns
                ]
        return None

    def get(self, path: str, *, timeout_s: float | None = None) -> tuple[int, Any]:
        self.timeouts_seen.append(("get", path, timeout_s))
        self._maybe_fail("get", path, timeout_s)
        for needle, hook in list(self.get_hooks.items()):
            if needle in path:
                del self.get_hooks[needle]
                hook(self)
        if path in self.list_override:
            return 200, copy.deepcopy(self.list_override[path])
        if path == "/version":
            return 200, copy.deepcopy(self.version)
        if path == "/apis/storage.k8s.io/v1/csinodes":
            return 200, {"items": [copy.deepcopy(self.csinode)]}
        if path == self.m.object_path("CSINode", NODE):
            return 200, copy.deepcopy(self.csinode)
        if "?" in path:
            base, query = path.split("?", 1)
            sel = urllib.parse.parse_qs(query).get("labelSelector", [""])[0]
            key, _, val = sel.partition("=")
            items = [
                copy.deepcopy(o) for p, o in self.objs.items()
                if p.startswith(base + "/") and (o["metadata"].get("labels") or {}).get(key) == val
            ]
            if val.endswith("-controller"):
                self.ctrl_pod_lists += 1
                if self.restart_bump and self.ctrl_pod_lists > 1:
                    for it in items:
                        it["status"]["containerStatuses"][0]["restartCount"] = 1
                if self.duplicate_restart_status:  # R6 P1-10: two contradictory csi-provisioner statuses
                    for it in items:
                        it["status"]["containerStatuses"].append({"name": "csi-provisioner", "restartCount": 3})
                if self.restart_count_missing:  # R5 P1-8: evidence absent, never "0 restarts"
                    for it in items:
                        for cs in it["status"]["containerStatuses"]:
                            if cs["name"] == "csi-provisioner":
                                cs.pop("restartCount", None)
            return 200, {"items": items}
        listed = self._list(path)
        if listed is not None:
            return 200, {"items": listed}
        o = self.objs.get(path)
        if o is None:
            return 404, None
        o = copy.deepcopy(o)
        if o.get("kind") == "Lease" and o["metadata"]["name"] == self.m.PROVISIONER_LEASE:
            self.lease_reads += 1
            now = self.clock()
            if self.lease_creep_rate is not None:
                o["spec"]["renewTime"] = stamp(START + (now - START) * self.lease_creep_rate)
            else:
                if self.lease_stale_after is not None:
                    now = min(now, START + self.lease_stale_after)
                period = self.lease_renew_period
                o["spec"]["renewTime"] = stamp((now // period) * period)
            if self.lease_reads > 1 and self.lease_flip == "holder":
                o["spec"]["holderIdentity"] = "another-replica"
            if self.lease_reads > 1 and self.lease_flip == "transitions":
                o["spec"]["leaseTransitions"] = 1
            if self.lease_reads > 1 and self.lease_flip == "recreated":
                o["metadata"]["uid"] = "lease-recreated"
        return 200, o

    def _reclaim_for(self, pvc_uid: str) -> None:
        for p, pv in list(self.objs.items()):
            if pv.get("kind") == "PersistentVolume" and (pv["spec"].get("claimRef") or {}).get("uid") == pvc_uid:
                pv_name = pv["metadata"]["name"]
                if self.filer_reset_on_reclaim:
                    self.filer_files.clear()
                    self.filer_dirs.clear()
                else:
                    if not self.filer_retain:
                        self.filer_dirs.discard(f"/buckets/{pv_name}")
                    if self.filer_retain in (False, "dir"):
                        for k in [k for k in self.filer_files if k.startswith(f"/buckets/{pv_name}/")]:
                            del self.filer_files[k]
                    if self.filer_corrupt_sentinel:
                        for k in list(self.filer_files):
                            if k.startswith("/rk-swfs-sentinel-"):
                                self.filer_files[k] = b"tampered-sentinel-bytes"
                del self.objs[p]

    def delete(self, path: str, uid: str, *, timeout_s: float | None = None) -> int:
        self.timeouts_seen.append(("delete", path, timeout_s))
        self._maybe_fail("delete", path, timeout_s)
        self.deletes.append(path)
        self.delete_calls.append((path, uid))
        o = self.objs.get(path)
        if o is None:
            return 404
        if o["metadata"].get("uid") != uid:
            return 409
        del self.objs[path]
        kind = o.get("kind")
        hook = self.delete_hooks.get(kind)
        if kind == "Namespace":
            ns = o["metadata"]["name"]
            for p in [p for p in self.objs if f"/namespaces/{ns}/" in p]:
                del self.objs[p]
            self.csinode["spec"]["drivers"] = []
        elif kind == "PersistentVolumeClaim" and self.reclaim:
            self._reclaim_for(o["metadata"]["uid"])
        elif kind == "Pod" and "rustkube.io/payload-role" in (o["metadata"].get("labels") or {}):
            pv_names = [
                self.objs.get(self.m.object_path("PersistentVolumeClaim", v["persistentVolumeClaim"]["claimName"], o["metadata"]["namespace"]), {})
                .get("spec", {}).get("volumeName")
                for v in o["spec"].get("volumes", []) if "persistentVolumeClaim" in v
            ]
            for pv_name in pv_names:
                if pv_name and self.detach:
                    if self.detach_mode == "keep_false":
                        va = self.objs.get(self._va_path(pv_name))
                        if va is not None:
                            va["status"]["attached"] = False
                    else:
                        self.objs.pop(self._va_path(pv_name), None)
            if self.host_unpublish:
                self.host_mounts.pop(uid, None)
            if self.erase_on_reader_delete and o["metadata"]["labels"].get("rustkube.io/payload-role") == "reader":
                for pv_name in pv_names:
                    for k in [k for k in self.filer_files if k.startswith(f"/buckets/{pv_name}/")]:
                        del self.filer_files[k]
                    self.filer_dirs.discard(f"/buckets/{pv_name}")
        if hook is not None:
            hook(self)
        return 200

    def patch_merge(self, kind: str, name: str, namespace: str, patch: dict[str, Any]) -> dict[str, Any]:
        path = self.m.object_path(kind, name, namespace)
        self.patches.append(copy.deepcopy(patch))
        o = self.objs.get(path)
        if o is None:
            raise self.m.ApiError(404, "NotFound", f"{path} not found")
        pmeta = patch.get("metadata") or {}
        if "uid" in pmeta and pmeta["uid"] != o["metadata"]["uid"]:
            raise self.m.ApiError(409, "Conflict", "Precondition failed: UID in precondition")
        if self.patch_conflicts > 0:
            self.patch_conflicts -= 1
            self._bump(o)
            raise self.m.ApiError(409, "Conflict", "the object has been modified")
        if "resourceVersion" in pmeta and pmeta["resourceVersion"] != o["metadata"].get("resourceVersion"):
            raise self.m.ApiError(409, "Conflict", "the object has been modified")
        size = patch["spec"]["resources"]["requests"]["storage"]
        o["spec"]["resources"]["requests"]["storage"] = size
        self._bump(o)
        if self.expand and o["spec"].get("volumeName"):
            self.objs[self.m.object_path("PersistentVolume", o["spec"]["volumeName"])]["spec"]["capacity"]["storage"] = size
            if not self.expand_pv_only:
                o["status"]["capacity"]["storage"] = size
        return copy.deepcopy(o)

    def logs(self, namespace: str, pod: str, container: str) -> str:
        return self.pod_logs.get(self.m.object_path("Pod", pod, namespace), "")


def make_args(m: Any, *extra: str) -> argparse.Namespace:
    args = m.parse_args(["--kubeconfig", "/nonexistent/kubeconfig", "--run-token", TOKEN, "--lease-window-s", "30", *extra])
    m.validate_cli_args(args)
    return args


def run_scenario(
    m: Any, cluster: FakeCluster | None = None, *extra: str, with_host_mounts: bool = True, **faults: Any
) -> tuple[dict[str, Any], FakeCluster]:
    clock = FakeClock()
    cluster = cluster or FakeCluster(m, clock, **faults)
    cluster.clock = clock
    guard = m.SignalGuard()
    hm = (lambda: m.parse_mountinfo(cluster.host_mountinfo())) if with_host_mounts else None
    with mock.patch.object(m, "CLOCK", clock), mock.patch.object(m, "SLEEP", clock.sleep), mock.patch.object(
        m, "log", lambda _msg: None
    ), mock.patch.object(m, "SIGNALS", guard):
        report = m.run_gate(cluster, make_args(m, *extra), m.load_versions(), host_mounts=hm)
    return report, cluster


def names_for(m: Any) -> Any:
    return m.run_names(TOKEN)


def pvc_path(m: Any) -> str:
    n = names_for(m)
    return m.object_path("PersistentVolumeClaim", n.pvc, n.namespace)


# ---------------------------------------------------------------------------
# Scenario checks (shared by unit tests and mutation kills)
# ---------------------------------------------------------------------------


def sc_happy(m: Any) -> None:
    report, cl = run_scenario(m)
    expect(report.get("error") is None, f"unexpected error {report.get('error')}")
    for c in m.CRITERIA:
        expect(report["criteria"][c]["ok"] is True, f"criterion {c} not ok: {report['criteria'][c]}")
    expect(report["passed"] is True and report["counts_for_gate"] is True, "happy run must pass and count")
    expect(report["verdict"] == "PASS" and report["verdict_reasons"] == [], f"verdict {report.get('verdict_reasons')}")
    expect(report["identity"]["target"] == "rustkube", "identity must be rustkube")
    expect(cl.token_objects() == [], f"run objects left behind: {cl.token_objects()}")
    expect(cl.pvs() == [], f"PV left behind: {cl.pvs()}")
    expect(cl.csinode["spec"]["drivers"] == [], "driver still registered")
    expect(report["criteria"]["reader_payload"]["sha256"] == report["payload"]["sha256"], "reader sha mismatch")
    kinds = [e["kind"] for e in report["teardown"]["ledger"]]
    expect(kinds[0] == "Namespace" and "CSIDriver" in kinds and "StorageClass" in kinds, f"ledger kinds {kinds}")
    expect(all(m.is_cluster_scoped(k) for k in kinds), "ledger must only hold cluster-scoped objects")
    w = report["criteria"]["writer_payload"]
    expect(w["mount"]["fstype"] == "fuse.seaweedfs" and w["filer"]["http"] == 200, f"writer evidence {w}")
    expect(w["unpublished"]["host_mounts_gone"] is True and len(w["host_publish_mounts"]) == 1, f"writer unpublish {w}")
    r = report["criteria"]["pv_reclaimed"]["backing_deleted"]
    expect(r["payload"]["http"] == 404 and r["directory"]["http"] == 404, f"reclaim evidence {r}")
    expect(
        r["sentinel_before"]["http"] == 200 and r["sentinel_after"]["http"] == 200
        and r["sentinel_after"]["sha256"] == r["sentinel_before"]["sha256"],
        f"sentinel continuity {r}",
    )
    ve = report["criteria"]["volume_expansion"]
    expect(ve["pv_initial"] == 1 << 30 and ve["pv_final"] == 2 << 30 and ve["pvc_final"] == 2 << 30, f"expansion {ve}")
    expect(report["criteria"]["leader_election_stable"]["renewals_observed"] >= 10, "lease renewals must be observed")


# --- P1-1: --allow-control never counts --------------------------------------


def sc_identity_partial(m: Any) -> None:
    v = dict(RUSTKUBE_VERSION, gitCommit="0123abc")
    report, cl = run_scenario(m, version=v)
    expect(report["passed"] is False and report["counts_for_gate"] is False, "partial identity must not pass")
    expect("not RustKube" in (report.get("error") or ""), f"want identity refusal, got {report.get('error')}")
    expect(cl.creates == [] and cl.deletes == [], "nothing may be created or deleted on refusal")


def sc_identity_control_refused(m: Any) -> None:
    report, cl = run_scenario(m, version=CONTROL_VERSION)
    expect("not RustKube" in (report.get("error") or ""), "control without --allow-control must be refused")
    expect(cl.creates == [] and cl.deletes == [], "nothing may be created or deleted on refusal")


def sc_identity_control_allowed(m: Any) -> None:
    report, _ = run_scenario(m, None, "--allow-control", version=CONTROL_VERSION)
    expect(report["passed"] is True, f"control run should still execute fully: {report.get('error')}")
    expect(report["identity"]["target"] == "control", "identity must be control")
    expect(report["counts_for_gate"] is False, "control run must never count for the gate")


def sc_allow_control_on_rustkube(m: Any) -> None:
    report, _ = run_scenario(m, None, "--allow-control")
    expect(report["passed"] is True, f"run should execute fully: {report.get('error')}")
    expect(report["identity"]["target"] == "rustkube", "target is still identified as rustkube")
    expect(report["identity"]["counts_for_gate"] is False, "--allow-control identity must not count")
    expect(report["counts_for_gate"] is False, "--allow-control must never count, even on RustKube")


def k_identity_control_flag(m: Any) -> None:
    out = m.evaluate_identity(CONTROL_VERSION, allow_control=True)
    expect(out["counts_for_gate"] is False and out["target"] == "control", f"control identity {out}")
    out = m.evaluate_identity(RUSTKUBE_VERSION, allow_control=True)
    expect(out["counts_for_gate"] is False and out["allow_control"] is True, "--allow-control on RustKube must not count")
    out = m.evaluate_identity(RUSTKUBE_VERSION, allow_control=False)
    expect(out["counts_for_gate"] is True and out["target"] == "rustkube", "plain RustKube run counts")
    expect_raises(m, lambda: m.evaluate_identity(None, allow_control=False), "not RustKube")


def k_finalize_forged_identity(m: Any) -> None:
    ok = {c: {"ok": True} for c in m.CRITERIA}
    for role_key in ("writer_payload", "reader_payload"):
        ok[role_key] = {
            "ok": True,
            "host_publish_mounts": ["/var/lib/kubelet/csi/pods/u/volumes/x/mount"],
            "unpublished": {"volume_attachment_detached": True, "host_mounts_gone": True},
        }
    rep = {"criteria": copy.deepcopy(ok), "identity": {"target": "control", "counts_for_gate": True}}
    out = m.finalize_report(rep)
    expect(out["passed"] is True and out["counts_for_gate"] is False, "only a rustkube target may count")
    rep = {"criteria": copy.deepcopy(ok), "allow_control": True, "identity": {"target": "rustkube", "counts_for_gate": True}}
    expect(m.finalize_report(rep)["counts_for_gate"] is False, "report-level allow_control must revoke counting")
    rep = {"criteria": copy.deepcopy(ok), "identity": {"target": "rustkube", "counts_for_gate": True, "allow_control": True}}
    expect(m.finalize_report(rep)["counts_for_gate"] is False, "identity-level allow_control must revoke counting")
    # Missing node-side unpublish evidence must never count for the gate.
    no_unpub = copy.deepcopy(ok)
    no_unpub["writer_payload"]["unpublished"]["host_mounts_gone"] = False
    out = m.finalize_report({"criteria": no_unpub, "identity": {"target": "rustkube", "counts_for_gate": True}})
    expect(out["passed"] is True and out["node_unpublish_verified"] is False and out["counts_for_gate"] is False, "missing host unpublish cannot count")
    no_pub = copy.deepcopy(ok)
    no_pub["reader_payload"]["host_publish_mounts"] = []
    out = m.finalize_report({"criteria": no_pub, "identity": {"target": "rustkube", "counts_for_gate": True}})
    expect(out["counts_for_gate"] is False, "empty host_publish_mounts cannot count")
    rep = {"criteria": {c: copy.deepcopy(ok[c]) for c in m.CRITERIA if c != "pv_reclaimed"}, "identity": {"target": "rustkube", "counts_for_gate": True}}
    out = m.finalize_report(rep)
    expect(out["passed"] is False and out["criteria"]["pv_reclaimed"]["ok"] is False, "missing criterion must fail")
    rep = {"criteria": copy.deepcopy(ok), "cancelled": ["SIGTERM"], "identity": {"target": "rustkube", "counts_for_gate": True}}
    out = m.finalize_report(rep)
    expect(out["passed"] is False and out["verdict"] == "FAIL" and out["counts_for_gate"] is False, "cancel must fail")
    rep = {"criteria": copy.deepcopy(ok), "mode": "node-local", "identity": {"target": "rustkube", "counts_for_gate": True}}
    out = m.finalize_report(rep)
    expect(out["passed"] is False, "node-local verdict without completed cleanup must fail")
    rep["node_local_cleanup"] = {"clean": False, "problems": ["x"]}
    expect(m.finalize_report(rep)["counts_for_gate"] is False, "unclean node-local cleanup must fail")
    rep["node_local_cleanup"] = {"clean": True, "problems": []}
    expect(m.finalize_report(rep)["counts_for_gate"] is True, "clean node-local cleanup may count")


# --- registration / payload ---------------------------------------------------


def sc_csinode_bad_nodeid(m: Any) -> None:
    report, cl = run_scenario(m, node_id="some-other-node")
    expect(report["criteria"]["csi_driver_registered"]["ok"] is False, "wrong nodeID must fail registration")
    expect("nodeID" in (report.get("error") or ""), f"error should name nodeID: {report.get('error')}")
    expect(report["criteria"]["teardown_clean"]["ok"] is True and cl.token_objects() == [], "failed run must still clean up")


def sc_csinode_missing(m: Any) -> None:
    report, _ = run_scenario(m, register=False)
    expect(report["criteria"]["csi_driver_registered"]["ok"] is False and report["passed"] is False, "missing registration")


def k_csinode_duplicate(m: Any) -> None:
    drivers = [{"name": m.DRIVER_NAME, "nodeID": NODE}, {"name": m.DRIVER_NAME, "nodeID": NODE}]
    obj = {"metadata": {"name": NODE}, "spec": {"drivers": drivers}}
    expect_raises(m, lambda: m.check_csinode_registration(obj, m.DRIVER_NAME, NODE), "2 times")
    expect_raises(m, lambda: m.check_csinode_registration({"metadata": {"name": NODE}, "spec": {}}, m.DRIVER_NAME, NODE), "0 times")
    ok = {"metadata": {"name": NODE}, "spec": {"drivers": [{"name": "other.csi"}, {"name": m.DRIVER_NAME, "nodeID": NODE}]}}
    expect(m.check_csinode_registration(ok, m.DRIVER_NAME, NODE) == {"node": NODE, "nodeID": NODE}, "valid registration")


def sc_payload_mismatch(m: Any) -> None:
    report, cl = run_scenario(m, corrupt_read=True)
    crit = report["criteria"]
    expect(crit["writer_payload"]["ok"] is True, "writer should pass")
    expect(crit["reader_payload"]["ok"] is False, "corrupted read-back must fail the reader criterion")
    expect("SHA-256 mismatch" in (report.get("error") or ""), f"want SHA-256 mismatch, got {report.get('error')}")
    expect(report["passed"] is False and cl.token_objects() == [], "mismatch run fails and cleans up")


def k_payload_size(m: Any) -> None:
    sha = hashlib.sha256(b"abc").hexdigest()
    log_text = f"RK_SWFS_SHA256={sha}\nRK_SWFS_SIZE=4\n"
    expect_raises(m, lambda: m.verify_payload(sha, 3, log_text, "reader"), "size mismatch")
    good = f"noise\nRK_SWFS_SHA256={sha}\nRK_SWFS_SIZE=3\n"
    expect(m.verify_payload(sha, 3, good, "reader") == {"sha256": sha, "size": 3}, "valid payload report")
    expect_raises(m, lambda: m.verify_payload(sha, 3, good + good, "reader"), "exactly one")
    expect_raises(m, lambda: m.verify_payload(sha, 3, "RK_SWFS_SHA256=\nRK_SWFS_SIZE=3\n", "reader"), "64")


# --- P1-2: real CSI backing + independent filer read + unpublish evidence -------


def sc_not_fuse_backed(m: Any) -> None:
    report, cl = run_scenario(m, fstype="overlay")
    expect(report["criteria"]["writer_payload"]["ok"] is False, "a non-SeaweedFS /data must fail the writer")
    expect("fuse.seaweedfs" in (report.get("error") or ""), f"want fstype refusal, got {report.get('error')}")
    expect(cl.token_objects() == [], "cleanup after backing failure")


def sc_filer_missing_payload(m: Any) -> None:
    report, _ = run_scenario(m, filer_write=False)
    expect(report["criteria"]["writer_payload"]["ok"] is False, "payload absent from the filer must fail")
    expect("filer does not serve the payload" in (report.get("error") or ""), f"{report.get('error')}")


def sc_reader_other_source(m: Any) -> None:
    report, _ = run_scenario(m, reader_source="10.96.0.4:8888:/buckets/someone-else")
    expect(report["criteria"]["reader_payload"]["ok"] is False, "a different SeaweedFS source must fail the reader")
    expect("not the same volume" in (report.get("error") or ""), f"{report.get('error')}")


def sc_not_detached(m: Any) -> None:
    report, _ = run_scenario(m, detach=False)
    expect(report["criteria"]["writer_payload"]["ok"] is False, "a VolumeAttachment that never detaches must fail")
    expect("unpublished + detached" in (report.get("error") or ""), f"{report.get('error')}")


def sc_never_attached(m: Any) -> None:
    report, _ = run_scenario(m, attach=False)
    expect(report["criteria"]["writer_payload"]["ok"] is False, "an unattached VolumeAttachment must fail")
    expect("VolumeAttachment attached" in (report.get("error") or ""), f"{report.get('error')}")


def sc_host_mount_lingers(m: Any) -> None:
    clock = FakeClock()
    cl = FakeCluster(m, clock, host_unpublish=False)
    with mock.patch.object(m, "CLOCK", clock), mock.patch.object(m, "SLEEP", clock.sleep), mock.patch.object(
        m, "log", lambda _msg: None
    ), mock.patch.object(m, "SIGNALS", m.SignalGuard()):
        report = m.run_gate(
            cl, make_args(m), m.load_versions(), host_mounts=lambda: m.parse_mountinfo(cl.host_mountinfo())
        )
    expect(report["criteria"]["writer_payload"]["ok"] is False, "host publish mount that survives Pod deletion must fail")
    expect("unpublished" in (report.get("error") or ""), f"{report.get('error')}")


def k_pod_csi_mount(m: Any) -> None:
    line = "RK_SWFS_MOUNTINFO=1 2 0:5 / /data rw - fuse.seaweedfs 10.96.0.1:8888:/buckets/v rw\n"
    expect(m.check_pod_csi_mount(line, "w")["fstype"] == "fuse.seaweedfs", "valid fuse mount")
    expect_raises(m, lambda: m.check_pod_csi_mount(line.replace("fuse.seaweedfs", "ext4"), "w"), "not backed")
    expect_raises(m, lambda: m.check_pod_csi_mount(line + line, "w"), "exactly one")
    expect_raises(m, lambda: m.check_pod_csi_mount("", "w"), "exactly one")
    expect_raises(m, lambda: m.check_pod_csi_mount(line.replace(" /data ", " /other "), "w"), "not /data")


def k_filer_probe(m: Any) -> None:
    sha = hashlib.sha256(b"abc").hexdigest()
    text = f"RK_SWFS_FILER_0=200 0\nRK_SWFS_FILER_SHA256_0={sha}\nRK_SWFS_FILER_SIZE_0=3\nRK_SWFS_FILER_1=404 1\nRK_SWFS_FILER_DONE=2\n"
    res = m.parse_filer_probe(text, 2)
    expect(m.evaluate_filer_present(res[0], sha, 3)["http"] == 200, "present")
    expect(m.evaluate_filer_absent(res[1], "x")["http"] == 404, "absent")
    expect_raises(m, lambda: m.evaluate_filer_absent(res[0], "x"), "still present")
    expect_raises(m, lambda: m.evaluate_filer_present(res[1], sha, 3), "does not serve")
    expect_raises(m, lambda: m.evaluate_filer_present(res[0], sha, 4), "size mismatch")
    down = m.parse_filer_probe("RK_SWFS_FILER_0=none 4\nRK_SWFS_FILER_DONE=1\n", 1)
    expect_raises(m, lambda: m.evaluate_filer_absent(down[0], "x"), "unprovable")
    expect_raises(m, lambda: m.parse_filer_probe("RK_SWFS_FILER_0=404 1\n", 1), "did not finish")
    expect_raises(m, lambda: m.filer_url("10.96.0.1:8888", "/buckets/../etc"), "unsafe")


def k_volume_attachments(m: Any) -> None:
    va = {"spec": {"attacher": m.DRIVER_NAME, "nodeName": NODE, "source": {"persistentVolumeName": "pv1"}}, "status": {"attached": True}}
    other = copy.deepcopy(va)
    other["spec"]["attacher"] = "other.csi"
    vas = m.volume_attachments_for([va, other], "pv1", NODE)
    expect(len(vas) == 1 and m.evaluate_attached(vas) and not m.evaluate_detached(vas), "attached")
    expect(m.evaluate_detached([]) and not m.evaluate_attached([]), "absent = detached")
    still_present = copy.deepcopy(va)
    still_present["status"]["attached"] = False
    expect(not m.evaluate_detached([still_present]) and not m.evaluate_attached([still_present]), "VA with attached=false still present is NOT gone")


# --- P1-3: expansion on the same objects from a captured baseline ---------------


def sc_expand_disabled(m: Any) -> None:
    report, cl = run_scenario(m, expand=False)
    expect(report["criteria"]["volume_expansion"]["ok"] is False, "expansion must fail")
    expect("PV capacity expanded on the same PV" in (report.get("error") or ""), f"{report.get('error')}")
    expect(cl.token_objects() == [], "cleanup after expansion failure")


def sc_expand_pvc_status_stuck(m: Any) -> None:
    report, _ = run_scenario(m, expand_pv_only=True)
    expect(report["criteria"]["volume_expansion"]["ok"] is False, "PVC status that never grows must fail")
    expect("PV + PVC status capacity expanded" in (report.get("error") or ""), f"{report.get('error')}")
    expect(report["criteria"]["reader_payload"]["ok"] is True, "the reader mount (node expansion) happens first")


def sc_initial_already_large(m: Any) -> None:
    report, cl = run_scenario(m, provision_capacity="4Gi")
    expect(report["criteria"]["volume_expansion"]["ok"] is False, "initial >= target proves nothing")
    expect("already >= target" in (report.get("error") or ""), f"{report.get('error')}")
    expect(cl.patches == [], "no resize may be sent once growth is unprovable")


def sc_pv_replaced_during_expansion(m: Any) -> None:
    def swap_pv(c: FakeCluster) -> None:
        for p in c.pvs():
            c.objs[p]["metadata"]["uid"] = "replacement-pv-uid"

    clock = FakeClock()
    cl = FakeCluster(m, clock)
    orig = cl.patch_merge

    def patch_then_swap(*a: Any, **kw: Any) -> Any:
        out = orig(*a, **kw)
        swap_pv(cl)
        return out

    cl.patch_merge = patch_then_swap  # type: ignore[method-assign]
    report, cl = run_scenario(m, cl)
    expect(report["criteria"]["volume_expansion"]["ok"] is False, "a replaced PV must not count as grown")
    expect("PV uid changed" in (report.get("error") or ""), f"{report.get('error')}")


def sc_resize_patch_preconditions(m: Any) -> None:
    report, cl = run_scenario(m, patch_conflicts=2)
    expect(report["criteria"]["volume_expansion"]["ok"] is True, f"conflicts must be retried: {report.get('error')}")
    expect(len(cl.patches) == 3, f"want 3 patch attempts, got {len(cl.patches)}")
    for p in cl.patches:
        meta = p.get("metadata") or {}
        expect(bool(meta.get("uid")) and bool(meta.get("resourceVersion")), f"patch lacks uid/resourceVersion: {p}")


def k_expansion(m: Any) -> None:
    pv = {"metadata": {"uid": "pv"}, "spec": {"capacity": {"storage": "1Gi"}}}
    pvc = {"metadata": {"uid": "pvc"}, "status": {"capacity": {"storage": "1Gi"}}}
    base = m.check_expansion_baseline(pv, pvc, "pv", "pvc", 1 << 30, 2 << 30)
    expect(base == {"pv_initial": 1 << 30, "pvc_initial": 1 << 30}, f"baseline {base}")
    expect_raises(m, lambda: m.check_expansion_baseline(pv, pvc, "pv", "pvc", 1 << 30, 1 << 30), "already >= target")
    expect_raises(m, lambda: m.check_expansion_baseline(pv, pvc, "other", "pvc", 1 << 30, 2 << 30), "PV uid")
    expect_raises(m, lambda: m.check_expansion_baseline(pv, pvc, "pv", "other", 1 << 30, 2 << 30), "PVC uid")
    expect(m.evaluate_expansion(pv, pvc, "pv", "pvc", base, 2 << 30) is None, "not grown yet")
    big_pv = copy.deepcopy(pv)
    big_pv["spec"]["capacity"]["storage"] = "2Gi"
    expect(m.evaluate_expansion(big_pv, pvc, "pv", "pvc", base, 2 << 30) is None, "PVC status not grown")
    expect(m.evaluate_expansion(big_pv, pvc, "pv", "pvc", base, 2 << 30, require_pvc_status=False) == {"pv_final": 2 << 30}, "PV grown")
    expect(m.evaluate_expansion(pv, pvc, "pv", "pvc", base, 2 << 30, require_pvc_status=False) is None, "PV not grown")
    same = {"pv_initial": 2 << 30, "pvc_initial": 2 << 30}
    expect(m.evaluate_expansion(big_pv, pvc, "pv", "pvc", same, 2 << 30, require_pvc_status=False) is None, "no PV growth over the baseline")
    big_pvc = copy.deepcopy(pvc)
    big_pvc["status"]["capacity"]["storage"] = "2Gi"
    expect(m.evaluate_expansion(big_pv, big_pvc, "pv", "pvc", base, 2 << 30) == {"pv_final": 2 << 30, "pvc_final": 2 << 30}, "grown")
    expect(m.evaluate_expansion(big_pv, big_pvc, "pv", "pvc", {"pv_initial": 1 << 30, "pvc_initial": 2 << 30}, 2 << 30) is None, "PVC no growth")
    try:
        m.evaluate_expansion(big_pv, big_pvc, "other", "pvc", base, 2 << 30)
    except m.FatalError:
        pass
    else:
        raise AssertionError("replaced PV must be fatal")


# --- P1-4: continuous lease freshness ------------------------------------------


def sc_lease_holder_flip(m: Any) -> None:
    report, _ = run_scenario(m, lease_flip="holder")
    crit = report["criteria"]["leader_election_stable"]
    expect(crit["ok"] is False and any("holder changed" in e for e in crit.get("errors", [])), f"{crit}")


def sc_lease_transitions(m: Any) -> None:
    report, _ = run_scenario(m, lease_flip="transitions")
    crit = report["criteria"]["leader_election_stable"]
    expect(crit["ok"] is False and any("leaseTransitions" in e for e in crit.get("errors", [])), f"{crit}")


def sc_lease_recreated(m: Any) -> None:
    report, _ = run_scenario(m, lease_flip="recreated")
    crit = report["criteria"]["leader_election_stable"]
    expect(crit["ok"] is False and any("recreated" in e for e in crit.get("errors", [])), f"{crit}")


def sc_provisioner_restart(m: Any) -> None:
    report, _ = run_scenario(m, restart_bump=True)
    crit = report["criteria"]["leader_election_stable"]
    expect(crit["ok"] is False and any("restarted" in e for e in crit.get("errors", [])), f"{crit}")


def sc_lease_expired_mid_window(m: Any) -> None:
    # Renewals stop shortly after the run starts; the 15s lease expires long
    # before the 30s observation window ends.
    report, _ = run_scenario(m, lease_stale_after=1.0)
    crit = report["criteria"]["leader_election_stable"]
    expect(crit["ok"] is False and any("expired" in e or "did not advance" in e for e in crit.get("errors", [])), f"{crit}")


def sc_lease_renew_slower_than_duration(m: Any) -> None:
    report, _ = run_scenario(m, lease_renew_period=20.0)
    crit = report["criteria"]["leader_election_stable"]
    expect(crit["ok"] is False and any("expired" in e for e in crit.get("errors", [])), f"{crit}")


def sc_lease_no_duration(m: Any) -> None:
    report, _ = run_scenario(m, lease_duration=None)
    crit = report["criteria"]["leader_election_stable"]
    expect(crit["ok"] is False and any("leaseDurationSeconds" in e for e in crit.get("errors", [])), f"{crit}")


def _samples(m: Any, points: list[tuple[float, float]], duration: int = 15) -> list[Any]:
    return [m.LeaseSample(t=t, uid="l1", holder="h", transitions=0, renew=stamp(r), duration_s=duration) for t, r in points]


def k_lease_window(m: Any) -> None:
    base = _samples(m, [(0.0, 0.0)])[0]
    fresh = _samples(m, [(float(t), float(t - t % 2)) for t in range(0, 61, 2)])
    expect(m.evaluate_lease_samples(base, fresh, 0, 0, 60.0, 2.0)["ok"] is True, "continuously renewed lease")
    # Reviewer's case: one renewal at t=1s, duration 15s, observed for 60s.
    stale = _samples(m, [(float(t), 1.0 if t >= 1 else 0.0) for t in range(0, 61, 2)])
    out = m.evaluate_lease_samples(base, stale, 0, 0, 60.0, 2.0)
    expect(out["ok"] is False and any("expired" in e for e in out["errors"]), f"stale lease must fail: {out}")
    # Server clock: renewTimes 20s apart with a 15s duration.
    gappy = _samples(m, [(float(t), float(t - t % 20)) for t in range(0, 61, 2)])
    out = m.evaluate_lease_samples(base, gappy, 0, 0, 60.0, 2.0)
    expect(out["ok"] is False and any("expired" in e for e in out["errors"]), f"20s renewals vs 15s lease must fail: {out}")
    # R2 P1-13: slow creep (+0.2s every 2s -> 54s behind wall clock on 15s lease).
    creeping = _samples(m, [(float(t), round(t * 0.1, 3)) for t in range(0, 61, 2)])
    out = m.evaluate_lease_samples(base, creeping, 0, 0, 60.0, 2.0)
    expect(out["ok"] is False and any("lagged" in e for e in out["errors"]), f"creeping lease must fail: {out}")
    # Jump-ahead-then-freeze: exercises harness last_change_t freshness independently of lag.
    jumped_then_frozen = _samples(m, [(0.0, 0.0), (2.0, 14.0), *[(float(t), 14.0) for t in range(4, 25, 2)]])
    out = m.evaluate_lease_samples(base, jumped_then_frozen, 0, 0, 20.0, 2.0)
    expect(out["ok"] is False and any("not renewed" in e for e in out["errors"]), f"frozen after jump must fail: {out}")
    # Server clock alone: renewTimes 20s apart although each change is seen promptly.
    jumpy = _samples(m, [(float(t), float(t * 10)) for t in range(0, 61, 2)])
    out = m.evaluate_lease_samples(base, jumpy, 0, 0, 60.0, 2.0)
    expect(out["ok"] is False and any("renewTime gap" in e for e in out["errors"]), f"renewTime gap must fail: {out}")
    out = m.evaluate_lease_samples(base, fresh[:5], 0, 0, 60.0, 2.0)
    expect(out["ok"] is False and any("window" in e for e in out["errors"]), "short window must fail")
    out = m.evaluate_lease_samples(base, [fresh[0], fresh[-1]], 0, 0, 60.0, 2.0)
    expect(out["ok"] is False and any("sampling gap" in e for e in out["errors"]), "sparse sampling cannot prove continuity")
    flat = _samples(m, [(float(t), 0.0) for t in range(0, 13, 2)])
    out = m.evaluate_lease_samples(base, flat, 0, 0, 12.0, 2.0)
    expect(out["ok"] is False and any("did not advance" in e for e in out["errors"]), f"no renewal must fail: {out}")
    recreated = [dataclasses.replace(s, uid="l2") for s in fresh]
    out = m.evaluate_lease_samples(base, recreated, 0, 0, 60.0, 2.0)
    expect(out["ok"] is False and any("recreated" in e for e in out["errors"]), "recreated lease must fail")
    out = m.evaluate_lease_samples(dataclasses.replace(base, holder=""), fresh, 0, 0, 60.0, 2.0)
    expect(out["ok"] is False, "no initial holder must fail")
    out = m.evaluate_lease_samples(dataclasses.replace(base, duration_s=None), fresh, 0, 0, 60.0, 2.0)
    expect(out["ok"] is False and any("leaseDurationSeconds" in e for e in out["errors"]), "duration required")
    out = m.evaluate_lease_samples(base, fresh, 0, 1, 60.0, 2.0)
    expect(out["ok"] is False and any("restarted" in e for e in out["errors"]), "restart must fail")


# --- P1-5: reclaim deletes backing filer data ---------------------------------


def sc_pv_not_reclaimed(m: Any) -> None:
    report, cl = run_scenario(m, reclaim=False)
    expect(report["criteria"]["pv_reclaimed"]["ok"] is False and report["passed"] is False, "PV left behind must fail")
    expect("PV deleted" in (report.get("error") or ""), f"want reclaim timeout, got {report.get('error')}")
    expect(cl.pvs() == [], f"teardown should remove this run's leftover PV: {cl.pvs()}")
    expect(any(d.startswith("PersistentVolume/") for d in report["teardown"]["deleted"]), "teardown must record the PV deletion")


def sc_filer_data_retained(m: Any) -> None:
    report, cl = run_scenario(m, filer_retain=True)
    expect(report["criteria"]["pv_reclaimed"]["ok"] is False, "PV gone but filer data kept must fail")
    expect("still present" in (report.get("error") or ""), f"{report.get('error')}")
    expect(cl.pvs() == [], "the PV API object itself was reclaimed")


def sc_filer_dir_retained(m: Any) -> None:
    report, _ = run_scenario(m, filer_retain="dir")
    expect(report["criteria"]["pv_reclaimed"]["ok"] is False, "a kept backing directory must fail reclaim")
    expect("directory" in (report.get("error") or ""), f"{report.get('error')}")


def sc_filer_unreachable_at_reclaim(m: Any) -> None:
    clock = FakeClock()
    cl = FakeCluster(m, clock)

    def go_down(c: FakeCluster) -> None:
        c.filer_down = True

    cl.delete_hooks["PersistentVolumeClaim"] = go_down
    report, _ = run_scenario(m, cl)
    expect(report["criteria"]["pv_reclaimed"]["ok"] is False, "an unreachable filer cannot prove deletion")
    expect("unprovable" in (report.get("error") or ""), f"{report.get('error')}")


def k_pv_reclaim_codes(m: Any) -> None:
    expect(m.evaluate_pv_reclaim(404) is True, "404 means reclaimed")
    expect(m.evaluate_pv_reclaim(200) is False, "200 means still present")
    expect_raises(m, lambda: m.evaluate_pv_reclaim(500), "unexpected HTTP 500")


def k_backing_dir(m: Any) -> None:
    pv = {"spec": {"csi": {"volumeHandle": "pvc-1"}}}
    expect(m.backing_filer_dir(pv) == "/buckets/pvc-1", "default /buckets/<handle>")
    pv_rooted = {"spec": {"csi": {"volumeHandle": "/buckets/pvc-1"}}}
    expect(m.backing_filer_dir(pv_rooted) == "/buckets/pvc-1", "already-rooted /buckets/<handle> not doubled")
    pv_rooted_slash = {"spec": {"csi": {"volumeHandle": "/buckets/pvc-1/"}}}
    expect(m.backing_filer_dir(pv_rooted_slash) == "/buckets/pvc-1", "trailing slash stripped on rooted handle")
    pv["spec"]["csi"]["volumeAttributes"] = {"path": "/custom/dir/"}
    expect(m.backing_filer_dir(pv) == "/custom/dir", "volumeAttributes.path wins")
    expect_raises(m, lambda: m.backing_filer_dir({"spec": {"csi": {}}}), "")
    expect_raises(m, lambda: m.backing_filer_dir({"spec": {"csi": {"volumeHandle": "/buckets"}}}), "")
    expect_raises(m, lambda: m.backing_filer_dir({"spec": {"csi": {"volumeHandle": "//buckets/pvc-1"}}}), "")
    expect_raises(m, lambda: m.backing_filer_dir({"spec": {"csi": {"volumeHandle": "/buckets/../etc/passwd"}}}), "")
    expect_raises(m, lambda: m.backing_filer_dir({"spec": {"csi": {"volumeAttributes": {"path": "/"}}}}), "")


# --- P1-6: preflight refuses foreign storage consumers ----------------------------


def _refused_before_create(m: Any, cl: FakeCluster, foreign: str) -> None:
    report, cl = run_scenario(m, cl)
    expect("refusing to run" in (report.get("error") or ""), f"want refusal, got {report.get('error')}")
    expect(cl.creates == [] and cl.deletes == [], f"nothing may be created/deleted: {cl.creates} {cl.deletes}")
    expect(foreign in cl.objs, "the foreign object must survive")
    expect(report["counts_for_gate"] is False, "refused run never counts")


def sc_foreign_storageclass(m: Any) -> None:
    cl = FakeCluster(m, FakeClock())
    p = cl.put_foreign({"kind": "StorageClass", "metadata": {"name": "prod-swfs"}, "provisioner": m.DRIVER_NAME})
    _refused_before_create(m, cl, p)


def sc_foreign_pv(m: Any) -> None:
    cl = FakeCluster(m, FakeClock())
    p = cl.put_foreign({"kind": "PersistentVolume", "metadata": {"name": "prod-pv"}, "spec": {"csi": {"driver": m.DRIVER_NAME}}})
    _refused_before_create(m, cl, p)


def sc_foreign_pvc(m: Any) -> None:
    cl = FakeCluster(m, FakeClock())
    cl.put_foreign({"kind": "Namespace", "metadata": {"name": "prod"}})
    p = cl.put_foreign({
        "kind": "PersistentVolumeClaim",
        "metadata": {"name": "data", "namespace": "prod", "annotations": {"volume.kubernetes.io/storage-provisioner": m.DRIVER_NAME}},
        "spec": {},
    })
    _refused_before_create(m, cl, p)


def sc_foreign_volumeattachment(m: Any) -> None:
    cl = FakeCluster(m, FakeClock())
    p = cl.put_foreign({"kind": "VolumeAttachment", "metadata": {"name": "csi-abc"}, "spec": {"attacher": m.DRIVER_NAME, "nodeName": NODE, "source": {"persistentVolumeName": "pv-foreign"}}})
    _refused_before_create(m, cl, p)


def sc_foreign_csidriver(m: Any) -> None:
    cl = FakeCluster(m, FakeClock())
    p = cl.put_foreign({"kind": "CSIDriver", "metadata": {"name": m.DRIVER_NAME, "labels": {"owner": "someone-else"}}, "spec": {}})
    _refused_before_create(m, cl, p)


def sc_unrelated_storage_ok(m: Any) -> None:
    cl = FakeCluster(m, FakeClock())
    cl.put_foreign({"kind": "StorageClass", "metadata": {"name": "local"}, "provisioner": "rancher.io/local-path"})
    cl.put_foreign({"kind": "PersistentVolume", "metadata": {"name": "other"}, "spec": {"csi": {"driver": "other.csi"}}})
    report, _ = run_scenario(m, cl)
    expect(report["passed"] is True, f"unrelated storage must not block the run: {report.get('error')}")


def sc_foreign_namespace(m: Any) -> None:
    cl = FakeCluster(m, FakeClock())
    names = names_for(m)
    path = cl.put_foreign({"kind": "Namespace", "metadata": {"name": names.namespace, "labels": {"owner": "x"}}})
    report, cl = run_scenario(m, cl)
    expect("not this run's" in (report.get("error") or ""), f"want ownership refusal, got {report.get('error')}")
    expect(cl.deletes == [] and path in cl.objs, "a pre-existing namespace must never be deleted")
    expect(report["teardown"]["ledger"] == [], "nothing may join the ledger")


# --- P1-7: recorded creation uids for every patch / delete ------------------------


def _sc_path(m: Any) -> str:
    return m.object_path("StorageClass", names_for(m).storage_class)


def sc_foreign_swap_storageclass(m: Any) -> None:
    report, cl = run_scenario(m, hooks={"PersistentVolumeClaim": lambda c: c.swap_foreign(_sc_path(m))})
    path = _sc_path(m)
    expect(path not in cl.deletes, "teardown must not even send DELETE for a foreign same-name StorageClass")
    expect(path in cl.objs, "foreign StorageClass must survive")
    expect(any(s.startswith(f"StorageClass/{names_for(m).storage_class}") for s in report["teardown"]["skipped_foreign"]), "skip must be reported")
    expect(report["criteria"]["teardown_clean"]["ok"] is False, "teardown cannot be clean with a foreign leftover")
    expect(cl.token_objects() == [], f"all owned objects must still be deleted: {cl.token_objects()}")


def sc_relabel_storageclass(m: Any) -> None:
    report, cl = run_scenario(m, hooks={"PersistentVolumeClaim": lambda c: c.strip_token(_sc_path(m))})
    path = _sc_path(m)
    expect(path not in cl.deletes and path in cl.objs, "an object that lost the run token must be left alone")
    expect(report["criteria"]["teardown_clean"]["ok"] is False, "teardown cannot be clean")


def sc_replaced_pvc_never_patched_or_deleted(m: Any) -> None:
    """A same-name, same-label replacement PVC (new uid) is never patched/deleted."""
    def replace_after_writer(c: FakeCluster) -> None:
        if any(p.endswith("/pods/swfs-writer") for p in c.creates):
            if not getattr(c, "_replaced", False):
                c._replaced = True  # type: ignore[attr-defined]
                c.replace_same_labels(pvc_path(m))

    clock = FakeClock()
    cl = FakeCluster(m, clock)
    cl.delete_hooks["Pod"] = replace_after_writer
    report, cl = run_scenario(m, cl)
    expect(report["passed"] is False, "a replaced PVC must fail the run")
    expect("replaced" in (report.get("error") or ""), f"{report.get('error')}")
    expect(cl.patches == [], f"no patch may reach the replacement PVC: {cl.patches}")
    expect(pvc_path(m) not in cl.deletes, "the replacement PVC must never get a DELETE")
    expect(any("PersistentVolumeClaim" in s for s in report["teardown"]["skipped_foreign"]), "replacement must be reported")


def sc_replaced_pvc_before_reclaim(m: Any) -> None:
    """The reclaim DELETE carries the recorded PVC uid, never the live one."""
    holder: dict[str, str] = {}

    def replace(c: FakeCluster) -> None:
        c.replace_same_labels(pvc_path(m))
        holder["uid"] = c.objs[pvc_path(m)]["metadata"]["uid"]

    report, cl = run_scenario(m, get_hooks={f"leases/external-resizer-{m.DRIVER_NAME}": replace})
    expect(report["criteria"]["pv_reclaimed"]["ok"] is False, "reclaim must fail on a replaced PVC")
    expect(bool(holder.get("uid")), "replacement happened")
    expect((pvc_path(m), holder["uid"]) not in cl.delete_calls, f"no DELETE may target the replacement: {cl.delete_calls}")
    expect(any(p == pvc_path(m) for p, _u in cl.delete_calls), "the reclaim DELETE was sent (with the recorded uid)")
    expect(any("PersistentVolumeClaim" in s for s in report["teardown"]["skipped_foreign"]), f"{report['teardown']}")


def sc_replaced_pod_never_deleted(m: Any) -> None:
    n = names_for(m)
    reader = m.object_path("Pod", n.reader, n.namespace)

    def replace_reader(c: FakeCluster) -> None:
        if reader in c.objs and not getattr(c, "_replaced", False):
            c._replaced = True  # type: ignore[attr-defined]
            c.replace_same_labels(reader)

    report, cl = run_scenario(m, hooks={"Pod": replace_reader})
    expect("replaced" in (report.get("error") or ""), f"{report.get('error')}")
    expect(report["passed"] is False, "replaced reader must fail the run")
    expect(reader not in cl.deletes, "the replacement reader Pod must never get a DELETE")
    expect(any(s.startswith(f"Pod/{n.namespace}/{n.reader}") for s in report["teardown"]["skipped_foreign"]), "replacement reported")


def sc_foreign_retain_pv_never_deleted(m: Any) -> None:
    n = names_for(m)
    foreign = {
        "kind": "PersistentVolume",
        "metadata": {"name": "foreign-retain"},
        "spec": {
            "claimRef": {"namespace": n.namespace, "name": n.pvc, "uid": "someone-elses-claim"},
            "storageClassName": n.storage_class,
            "csi": {"driver": m.DRIVER_NAME, "volumeHandle": "x"},
            "persistentVolumeReclaimPolicy": "Retain",
        },
    }
    report, cl = run_scenario(m, reclaim=False, hooks={"PersistentVolumeClaim": lambda c: c.put_foreign(foreign)})
    p = m.object_path("PersistentVolume", "foreign-retain")
    expect(p in cl.objs and p not in cl.deletes, "a foreign Retain PV with another claimRef.uid must never be deleted")
    expect("foreign-retain" not in report["teardown"]["pvs_found"], f"scan must not adopt it: {report['teardown']['pvs_found']}")


def k_owned_by_run(m: Any) -> None:
    labels = m.owned_labels(TOKEN)
    obj = {"metadata": {"uid": "u1", "labels": dict(labels)}}
    expect(m.owned_by_run(obj, TOKEN, "u1") is True, "own object")
    expect(m.owned_by_run(obj, TOKEN, "u2") is False, "same labels, different uid must not be owned")
    expect(m.owned_by_run(obj, TOKEN, "") is False, "missing recorded uid must not be owned")
    expect(m.owned_by_run(obj, "fedcba9876", "u1") is False, "other run token")
    no_gate = {"metadata": {"uid": "u1", "labels": {m.RUN_TOKEN_LABEL: TOKEN}}}
    expect(m.owned_by_run(no_gate, TOKEN, "u1") is False, "missing gate label")
    expect(m.owned_by_run(None, TOKEN, "u1") is False, "missing object")


def k_pv_owned_by_run(m: Any) -> None:
    n = names_for(m)
    pv = {"spec": {"claimRef": {"namespace": n.namespace, "name": n.pvc, "uid": "c1"}, "storageClassName": n.storage_class, "csi": {"driver": m.DRIVER_NAME}}}
    expect(m.pv_owned_by_run(pv, n, "c1") is True, "own PV")
    expect(m.pv_owned_by_run(pv, n, "c2") is False, "other claim uid")
    expect(m.pv_owned_by_run(pv, n, "") is False, "no recorded claim uid")
    other_sc = copy.deepcopy(pv)
    other_sc["spec"]["storageClassName"] = "default"
    expect(m.pv_owned_by_run(other_sc, n, "c1") is False, "other StorageClass")


def k_ledger_record(m: Any) -> None:
    ledger = m.OwnershipLedger(TOKEN)
    good = {"kind": "StorageClass", "metadata": {"name": "sc", "uid": "u1", "labels": m.owned_labels(TOKEN)}}
    ledger.record(good)
    expect(ledger.find("StorageClass") is not None, "recorded")
    bad = {"kind": "StorageClass", "metadata": {"name": "sc2", "uid": "u2", "labels": {}}}
    expect_raises(m, lambda: ledger.record(bad), "token label")
    nsd = {"kind": "Pod", "metadata": {"name": "p", "uid": "u3", "labels": m.owned_labels(TOKEN)}}
    expect_raises(m, lambda: ledger.record(nsd), "cluster-scoped")


# --- P1-8: unbound-but-provisioned PV discovered by claimRef.uid ------------------


def sc_unbound_pv_cleaned(m: Any) -> None:
    report, cl = run_scenario(m, bind=False, reclaim=False)
    expect(report["criteria"]["pvc_bound"]["ok"] is False, "PVC never bound")
    expect(len(report["teardown"]["pvs_found"]) == 1, f"the provisioned PV must be found by claimRef.uid: {report['teardown']}")
    expect("late_pvs_found" not in report["teardown"], f"unbound PV must be found before namespace deletion: {report['teardown']}")
    expect(cl.pvs() == [], f"provisioned-but-unbound PV must be cleaned up: {cl.pvs()}")
    expect(report["criteria"]["teardown_clean"]["ok"] is True, f"{report['teardown']}")


def sc_unbound_pv_withheld_is_unclean(m: Any) -> None:
    clock = FakeClock()
    cl = FakeCluster(m, clock, bind=False, reclaim=False)
    cl.fail_plan.append(["delete", "/api/v1/persistentvolumes/", 403, -1])
    report, cl = run_scenario(m, cl)
    expect(len(cl.pvs()) == 1, "PV withheld by the API")
    expect(report["criteria"]["teardown_clean"]["ok"] is False, "a withheld PV must make teardown unclean")


# --- P1-9: transient errors retried, every ledger item attempted -----------------


def sc_teardown_retries_transient(m: Any) -> None:
    clock = FakeClock()
    cl = FakeCluster(m, clock)
    cl.fail_plan.append(["delete", r"/namespaces/rk-swfs-csi-[0-9]+$", 503, 2])
    cl.fail_plan.append(["get", "/apis/rbac.authorization.k8s.io/v1/clusterroles/", 503, 3])
    names = names_for(m)
    report, cl = run_scenario(m, cl)
    expect(report["passed"] is True, f"transient 503s must be retried: {report.get('error')} {report.get('teardown')}")
    expect(cl.token_objects() == [], f"objects left: {cl.token_objects()}")
    expect(names.namespace in json.dumps(report["teardown"]["deleted"]), "namespace deleted after retries")


def sc_teardown_continues_after_failure(m: Any) -> None:
    clock = FakeClock()
    cl = FakeCluster(m, clock)
    n = names_for(m)
    ns_path = m.object_path("Namespace", n.namespace)
    cl.fail_plan.append(["delete", re.escape(ns_path) + "$", 503, -1])
    report, cl = run_scenario(m, cl)
    expect(report["criteria"]["teardown_clean"]["ok"] is False, "a namespace that cannot be deleted is unclean")
    expect(any(e.startswith(f"Namespace/{n.namespace}") for e in report["teardown"]["errors"]), f"{report['teardown']['errors']}")
    left = [p for p in cl.token_objects() if f"/namespaces/{n.namespace}/" not in p]
    expect(left == [ns_path], f"every other cluster-scoped object must still be deleted: {left}")


# --- P1-10: signals ---------------------------------------------------------------


def sc_sigterm_mid_run(m: Any) -> None:
    clock = FakeClock()
    cl = FakeCluster(m, clock)
    guard = m.SignalGuard()

    def fire(c: FakeCluster) -> None:
        os.kill(os.getpid(), signal.SIGTERM)

    cl.hooks["PersistentVolumeClaim"] = fire
    guard.install()
    try:
        with mock.patch.object(m, "CLOCK", clock), mock.patch.object(m, "SLEEP", clock.sleep), mock.patch.object(
            m, "log", lambda _msg: None
        ), mock.patch.object(m, "SIGNALS", guard):
            report = m.run_gate(cl, make_args(m), m.load_versions())
    finally:
        guard.restore()
    expect(report["cancelled"] == ["SIGTERM"], f"cancel must be recorded: {report.get('cancelled')}")
    expect("Cancelled" in (report.get("error") or ""), f"{report.get('error')}")
    expect(report["verdict"] == "FAIL" and report["counts_for_gate"] is False, "cancelled run must fail")
    expect(report["criteria"]["teardown_clean"]["ok"] is True and cl.token_objects() == [], "teardown must still run")
    expect(cl.pvs() == [], "PV must be reclaimed by teardown")


def sc_signal_during_teardown_is_shielded(m: Any) -> None:
    clock = FakeClock()
    cl = FakeCluster(m, clock)
    guard = m.SignalGuard()

    def fire(c: FakeCluster) -> None:
        guard.handle(signal.SIGINT)  # first and only signal: lands inside teardown

    cl.delete_hooks["Namespace"] = fire
    with mock.patch.object(m, "CLOCK", clock), mock.patch.object(m, "SLEEP", clock.sleep), mock.patch.object(
        m, "log", lambda _msg: None
    ), mock.patch.object(m, "SIGNALS", guard):
        report = m.run_gate(cl, make_args(m), m.load_versions())
    expect(report["cancelled"] == ["SIGINT"], f"{report['cancelled']}")
    expect(report["criteria"]["teardown_clean"]["ok"] is True and cl.token_objects() == [], f"teardown must finish: {report['teardown']}")
    expect(report["verdict"] == "FAIL" and report["counts_for_gate"] is False, "a signal in teardown still fails the run")


def k_main_installs_signals(m: Any) -> None:
    seen: list[Any] = []

    def fake_gate(*_a: Any, **_kw: Any) -> dict[str, Any]:
        seen.append((signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)))
        return {"criteria": {}}

    def fake_node_local(*_a: Any, **_kw: Any) -> dict[str, Any]:
        seen.append((signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)))
        return m.finalize_report({"criteria": {}, "mode": "node-local"})

    guard = m.SignalGuard()
    before = signal.getsignal(signal.SIGTERM)
    with mock.patch.object(m, "SIGNALS", guard), mock.patch.object(m, "run_gate", fake_gate), mock.patch.object(
        m, "run_node_local", fake_node_local
    ), mock.patch.object(m, "log", lambda _msg: None), mock.patch.object(m, "emit_stdout", lambda _t: True):
        rc1 = m.main(["--kubeconfig", "/nonexistent/kc"])
        rc2 = m.main(["--node-local", "--bin-dir", "/b", "--cni-bin-dir", "/c"])
    expect(rc1 == 1 and rc2 == 1, "failing reports exit 1")
    expect(len(seen) == 2, f"both modes must run: {seen}")
    for term, intr in seen:
        expect(term == guard.handle and intr == guard.handle, f"SIGTERM/SIGINT handlers must be installed in both modes: {seen}")
    expect(signal.getsignal(signal.SIGTERM) == before, "handlers restored after main")


# --- kubectl surface -----------------------------------------------------------


class FakeRunner:
    def __init__(self, rc: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.calls: list[tuple[list[str], str | None]] = []
        self.rc, self.stdout, self.stderr = rc, stdout, stderr

    def __call__(self, argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append((argv, kw.get("input")))
        return subprocess.CompletedProcess(argv, self.rc, self.stdout, self.stderr)


def k_delete_precondition(m: Any) -> None:
    r = FakeRunner()
    api = m.KubectlApi("kubectl", "/nonexistent/kc", runner=r)
    expect(api.delete("/apis/storage.k8s.io/v1/storageclasses/x", "uid-9") == 200, "delete ok")
    argv, stdin = r.calls[-1]
    expect(argv[:3] == ["kubectl", "--kubeconfig=/nonexistent/kc", "--request-timeout=30s"], f"argv {argv}")
    expect(argv[3:] == ["delete", "--raw", "/apis/storage.k8s.io/v1/storageclasses/x", "-f", "-"], f"argv {argv}")
    body = json.loads(stdin or "{}")
    expect(body.get("preconditions") == {"uid": "uid-9"}, f"DELETE must carry the uid precondition: {body}")
    r409 = FakeRunner(1, "", 'Error from server (Conflict): Precondition failed: UID in precondition: uid-9')
    expect(m.KubectlApi("kubectl", "kc", runner=r409).delete("/x/y", "uid-9") == 409, "precondition conflict -> 409")


def k_kubectl_classify(m: Any) -> None:
    r = FakeRunner(1, "", "Error from server (NotFound): the server could not find the requested resource")
    expect(m.KubectlApi("kubectl", "kc", runner=r).get("/api/v1/namespaces/x") == (404, None), "404")
    r = FakeRunner(0, '{"a": 1}', "")
    expect(m.KubectlApi("kubectl", "kc", runner=r).get("/version") == (200, {"a": 1}), "200")
    r = FakeRunner(1, "", 'Error from server (AlreadyExists): namespaces "x" already exists')
    try:
        m.KubectlApi("kubectl", "kc", runner=r).create({"kind": "Namespace", "metadata": {"name": "x"}})
    except m.ApiError as exc:
        expect(exc.code == 409 and exc.reason == "AlreadyExists", f"{exc.code} {exc.reason}")
    else:
        raise AssertionError("create must raise on AlreadyExists")
    for client_err in ('error: context "x" not found in kubeconfig', "The connection to the server was refused"):
        r = FakeRunner(1, "", client_err)
        try:
            m.KubectlApi("kubectl", "kc", runner=r).get("/apis/storage.k8s.io/v1/csidrivers/x")
        except m.ApiError as exc:
            expect(exc.code == 500, f"client-side error must not map to {exc.code}")
        else:
            raise AssertionError(f"client-side error {client_err!r} must raise, never read as NotFound")
    r = FakeRunner(1, "", "Error from server (Forbidden): nope")
    try:
        m.KubectlApi("kubectl", "kc", runner=r).get("/x")
    except m.ApiError as exc:
        expect(exc.code == 403, "forbidden")
    else:
        raise AssertionError("GET 403 must raise")
    r = FakeRunner(1, "", "Error from server (ServiceUnavailable): try later")
    try:
        m.KubectlApi("kubectl", "kc", runner=r).delete("/x/y", "u")
    except m.ApiError as exc:
        expect(exc.code == 503 and exc.code in m.TRANSIENT_CODES, f"503 must be transient, got {exc.code}")
    else:
        raise AssertionError("DELETE 503 must raise")
    r = FakeRunner(0, '{"metadata": {"uid": "u"}}', "")
    out = m.KubectlApi("kubectl", "kc", runner=r).patch_merge("PersistentVolumeClaim", "p", "ns", {"metadata": {"uid": "u", "resourceVersion": "7"}})
    expect(out == {"metadata": {"uid": "u"}}, "patch returns the object")
    expect(json.loads(r.calls[-1][0][r.calls[-1][0].index("-p") + 1])["metadata"] == {"uid": "u", "resourceVersion": "7"}, "patch body carries preconditions")


def k_with_retries(m: Any) -> None:
    calls = {"n": 0}

    def flaky() -> str:
        calls["n"] += 1
        if calls["n"] < 3:
            raise m.ApiError(503, "ServiceUnavailable", "x")
        return "ok"

    expect(m.with_retries(flaky, sleep=lambda _s: None) == "ok" and calls["n"] == 3, "transient retried")
    calls["n"] = 0

    def forbidden() -> str:
        calls["n"] += 1
        raise m.ApiError(403, "Forbidden", "x")

    try:
        m.with_retries(forbidden, sleep=lambda _s: None)
    except m.ApiError:
        expect(calls["n"] == 1, "non-transient errors are not retried")
    else:
        raise AssertionError("403 must propagate")


def k_pod_completion(m: Any) -> None:
    def pod(phase: str, code: int | None) -> dict[str, Any]:
        st = {"name": "w", "state": {"terminated": {"exitCode": code}} if code is not None else {"running": {}}}
        return {"status": {"phase": phase, "containerStatuses": [st]}}

    expect(m.classify_pod_completion(pod("Succeeded", 0), "w") == "succeeded", "succeeded")
    expect(m.classify_pod_completion(pod("Failed", 1), "w") == "failed", "failed")
    expect(m.classify_pod_completion(pod("Failed", None), "w") == "failed", "failed phase without exit code")
    expect(m.classify_pod_completion(pod("Running", 2), "w") == "failed", "nonzero exit")
    expect(m.classify_pod_completion(pod("Running", None), "w") == "pending", "running")
    expect(m.classify_pod_completion(pod("Succeeded", 0), "other") == "pending", "other container")
    expect(m.classify_holding_pod(pod("Running", None), "w") == "running", "holding")
    expect(m.classify_holding_pod(pod("Succeeded", 0), "w") == "failed", "exited before deletion")
    expect(m.classify_holding_pod(pod("Running", 0), "w") == "failed", "terminated container")
    expect(m.classify_holding_pod(pod("Pending", None), "w") == "pending", "pending")


def sc_writer_fail(m: Any) -> None:
    report, cl = run_scenario(m, writer_fail=True)
    expect(report["criteria"]["writer_payload"]["ok"] is False and "writer pod failed" in (report.get("error") or ""), f"{report.get('error')}")
    expect(cl.token_objects() == [], "cleanup after writer failure")


def _bound_pair(m: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    n = names_for(m)
    pvc = {"metadata": {"uid": "pvc-uid"}, "spec": {"volumeName": "pv1"}, "status": {"phase": "Bound"}}
    pv = {
        "metadata": {"name": "pv1", "uid": "pv-uid", "annotations": {"pv.kubernetes.io/provisioned-by": m.DRIVER_NAME}},
        "spec": {
            "csi": {"driver": m.DRIVER_NAME, "volumeHandle": "h"},
            "storageClassName": n.storage_class,
            "persistentVolumeReclaimPolicy": "Delete",
            "claimRef": {"namespace": n.namespace, "name": n.pvc, "uid": "pvc-uid"},
        },
        "status": {"phase": "Bound"},
    }
    return pvc, pv


def k_pvc_bound(m: Any) -> None:
    n = names_for(m)
    pvc, pv = _bound_pair(m)
    got = m.check_pvc_bound(pvc, pv, n, "pvc-uid")
    expect(got == {"pv": "pv1", "pv_uid": "pv-uid", "pvc_uid": "pvc-uid", "volumeHandle": "h"}, f"valid binding {got}")
    expect_raises(m, lambda: m.check_pvc_bound(pvc, pv, n, "replaced-uid"), "created uid")
    bad = copy.deepcopy(pv)
    bad["spec"]["csi"]["driver"] = "other.csi"
    expect_raises(m, lambda: m.check_pvc_bound(pvc, bad, n, "pvc-uid"), "csi.driver")
    bad = copy.deepcopy(pv)
    bad["spec"]["claimRef"]["uid"] = "someone-else"
    expect_raises(m, lambda: m.check_pvc_bound(pvc, bad, n, "pvc-uid"), "claimRef")
    bad = copy.deepcopy(pv)
    bad["spec"]["storageClassName"] = "default"
    expect_raises(m, lambda: m.check_pvc_bound(pvc, bad, n, "pvc-uid"), "StorageClass")
    bad = copy.deepcopy(pv)
    bad["spec"]["persistentVolumeReclaimPolicy"] = "Retain"
    expect_raises(m, lambda: m.check_pvc_bound(pvc, bad, n, "pvc-uid"), "reclaim")
    pending = copy.deepcopy(pvc)
    pending["status"]["phase"] = "Pending"
    expect_raises(m, lambda: m.check_pvc_bound(pending, pv, n, "pvc-uid"), "not Bound")


# --- P1-15: mountinfo -------------------------------------------------------------


def k_mountinfo_parse(m: Any) -> None:
    raw = (
        b"22 1 0:21 / / rw,relatime shared:1 - btrfs /dev/sda1 rw\n"
        b"36 22 0:30 / /var/lib/a\\040b rw shared:2 master:1 - tmpfs tmp\\011fs rw,size=1k\n"
    )
    es = m.parse_mountinfo(raw)
    expect([e.mount_point for e in es] == [b"/", b"/var/lib/a b"] and es[1].source == b"tmp\tfs", f"{es}")
    for bad in (
        b"22 1 0:21 / / rw shared:1 btrfs /dev/sda1 rw\n",  # no separator
        b"22 1 0:21 / /  rw - btrfs /dev/sda1 rw\n",  # double space
        b"22 1 0:21 / / rw - btrfs /dev/sda1\n",  # 2 fields after '-'
        b"22 1 0:21 / /a\\09x rw - btrfs /dev/sda1 rw\n",  # bad escape
        b"22 1 0:21 / rel rw - btrfs /dev/sda1 rw\n",  # relative mount point
        b"x 1 0:21 / / rw - btrfs /dev/sda1 rw\n",  # non-numeric id
        b"22 1 021 / / rw - btrfs /dev/sda1 rw\n",  # bad maj:min
    ):
        expect_raises(m, lambda b=bad: m.parse_mountinfo(b), "")
    expect_raises(m, lambda: m.parse_mountinfo("22 1 0:21 / / rw - btrfs x rw\n"), "bytes")
    es = m.parse_mountinfo(b"1 1 0:1 / /r/run rw - x x rw\n2 1 0:1 / /r/run/a rw - x x rw\n3 1 0:1 / /r/runx rw - x x rw\n")
    expect(m.mounts_beneath(es, b"/r/run") == [b"/r/run", b"/r/run/a"], "sibling prefix must not count as beneath")


# --- P1-11..16: node-local ------------------------------------------------------


class FakeProc:
    def __init__(self, node: "FakeNode", cmd: list[str]) -> None:
        self.node = node
        self.cmd = cmd
        self.pid = 4242
        self.returncode: int | None = None
        self.signals: list[int] = []
        self.reaped = False
        kc = cmd[cmd.index("--kubeconfig") + 1]
        if node.server_starts:
            pathlib.Path(kc).write_text("apiVersion: v1\n", encoding="utf-8")
        else:
            self.returncode = 1

    def poll(self) -> int | None:
        """Like Popen.poll(): an exited process is REAPED by it (R5 P1-3), so a
        stray poll() loses the pinned exit status / session identity."""
        if self.returncode is not None and not self.reaped:
            self.node.events.append("poll_reaped")
            self.reaped = True
        return self.returncode

    def peek(self) -> int | None:
        """waitid(WNOWAIT): exit status without reaping; ChildProcessError once reaped."""
        if self.reaped or (self.node.leader_reaped_early and self.returncode is not None):
            raise ChildProcessError(errno.ECHILD, "No child processes")
        return self.returncode

    def reap(self) -> int:
        expect(self.returncode is not None and not self.reaped, f"leader reaped twice or while running: {self.returncode}")
        self.node.events.append("reap_leader")
        self.reaped = True
        return self.returncode

    def send_signal(self, sig: int) -> None:
        self.signals.append(sig)
        if not self.node.ignore_term:
            self.returncode = self.node.exit_code

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is None:
            raise subprocess.TimeoutExpired(self.cmd, timeout or 0)
        return self.returncode

    def kill(self) -> None:
        self.signals.append(signal.SIGKILL)
        self.returncode = -9


class FakeNode:
    """Fake OS seams for --node-local; real dirs under a private anchor."""

    def __init__(self, m: Any, anchor: str, cluster: FakeCluster, **knobs: Any) -> None:
        self.m = m
        self.anchor = anchor
        self.cluster = cluster
        self.server_starts = knobs.get("server_starts", True)
        self.ignore_term = knobs.get("ignore_term", False)
        self.exit_code = knobs.get("exit_code", 0)
        self.leftover_mount = knobs.get("leftover_mount", False)
        self.umount_fails = knobs.get("umount_fails", False)
        self.descendant = knobs.get("descendant", False)
        self.unkillable = knobs.get("unkillable", False)
        self.populate_cgroup = knobs.get("populate_cgroup", False)
        # R4 P1-1: someone else reaps the server leader; its pid then names a foreign session.
        self.leader_reaped_early = knobs.get("leader_reaped_early", False)
        # R5 P1-5: the descendant's pid is recycled by a foreign process ("snapshot": right
        # after the /proc snapshot; "pidfd_open": right before the pidfd is opened).
        self.pid_reuse: str | None = knobs.get("pid_reuse")
        self.pidfd_error = knobs.get("pidfd_error", False)
        # R5 P1-6: "rename_away" moves the cgroup elsewhere before cleanup removes it;
        # "swap_at_rmdir" swaps a decoy in under its name right before rmdir.
        self.cgroup_tamper: str | None = knobs.get("cgroup_tamper")
        self.cgroup_path: str | None = None
        self.starttimes: dict[int, int] = {5555: 100}
        self.foreign: dict[int, int] = {}  # pid -> starttime of an unrelated process holding it
        self.foreign_signals: list[tuple[int, int]] = []
        self.pidfds: dict[int, tuple[str, int]] = {}
        self.signal_at: str | None = knobs.get("signal_at")
        # R6 P1-7: "unfrozen": the descendant forks + exits around every UNFROZEN listing (visible
        # only while the group is stopped AND the cgroup frozen); "zombie": its parent 5556 exits
        # during the first iteration's scans, leaving only an unreaped zombie child as evidence.
        self.scan_race: str | None = knobs.get("scan_race")
        self.freeze_fails = knobs.get("freeze_fails", False)
        self.cgroup_members: list[int] = list(knobs.get("cgroup_members", []))
        self.cg_frozen = False
        self.group_stopped = False
        self.table_calls = 0
        self.zombies: list[list[int]] = [[5556]] if self.scan_race == "zombie" else []
        # R6 P1-8: "recycled_parent": right after the first snapshot our descendant 5555 exits, its
        # pid is recycled by a foreign process that forks 5600 (snapshot: 5600 -> 5555 -> us);
        # "acausal": a foreign 5600 (start 50) claims ppid 5555 while our 5555 (start 100) lives.
        self.ancestry: str | None = knobs.get("ancestry")
        self.foreign_ppid: dict[int, int] = {}
        self.alive_extra: set[int] = set()
        self.killpgs: list[tuple[int, int]] = []
        self.procs: list[FakeProc] = []
        self.extra_mounts: list[bytes] = []
        self.umounted: list[bytes] = []
        self.killed: list[int] = []
        self.subreaper = False
        self.events: list[str] = []
        self.cgroup_root = f"{anchor}/cgroup"
        os.mkdir(self.cgroup_root, 0o700)

    def popen(self, cmd: list[str], **kw: Any) -> FakeProc:
        self.events.append("popen")
        expect(kw.get("start_new_session") is True, "server must start in its own session")
        p = FakeProc(self, cmd)
        self.procs.append(p)
        if self.descendant:
            self.alive_extra.add(5555)
        run_dir = cmd[cmd.index("--data-dir") + 1].rsplit("/", 1)[0]
        self.cgroup_path = cmd[cmd.index("--rt-cgroup-parent") + 1]
        self.cluster.kubelet_root = f"{run_dir}/data/kubelet"
        if self.leftover_mount:
            self.extra_mounts.append(f"{run_dir}/data/kubelet/pods/stuck/volumes/x/mount".encode())
        if self.populate_cgroup:
            cg = cmd[cmd.index("--rt-cgroup-parent") + 1]
            pathlib.Path(cg, "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
        if self.signal_at == "popen":
            self.m.SIGNALS.handle(signal.SIGTERM)  # spawned, handle not yet returned
        return p

    def killpg(self, pgid: int, sig: int) -> None:
        """Never a real killpg: routes to the fake server / its group."""
        self.events.append(f"killpg:{pgid}:{int(sig)}")
        self.killpgs.append((pgid, sig))
        if sig in (signal.SIGSTOP, signal.SIGCONT):
            self.group_stopped = sig == signal.SIGSTOP
            return
        for p in self.procs:
            if p.pid == pgid:
                if sig == signal.SIGKILL:
                    if p.returncode is None:
                        p.kill()
                else:
                    p.send_signal(sig)
        # 5555 is a setsid'd daemon (its own session): a group signal never reaches it.

    def _recycle(self, pid: int) -> None:
        """Our descendant exits and an unrelated process takes its pid."""
        self.alive_extra.discard(pid)
        self.foreign[pid] = 999

    def pidfd_open(self, pid: int) -> int:
        self.events.append(f"pidfd_open:{pid}")
        if self.pidfd_error:
            # It then exits on its own: the next scan is empty, yet a descendant we could not
            # signal safely still counts as a survivor (R5 P1-5).
            self.alive_extra.discard(pid)
            raise PermissionError(errno.EPERM, "injected pidfd_open failure")
        if self.pid_reuse == "pidfd_open" and pid in self.alive_extra:
            self._recycle(pid)
        if pid in self.alive_extra:
            target = ("ours", pid)
        elif pid in self.foreign:
            target = ("foreign", pid)
        else:
            raise ProcessLookupError(errno.ESRCH, "No such process")
        fd = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)  # a real fd: the harness closes it
        self.pidfds[fd] = target
        return fd

    def proc_starttime(self, pid: int) -> int | None:
        self.events.append(f"starttime:{pid}")
        if pid in self.alive_extra:
            return self.starttimes[pid]
        return self.foreign.get(pid)

    def pidfd_send_signal(self, fd: int, sig: int) -> None:
        kind, pid = self.pidfds[fd]
        self.events.append(f"pidfd_signal:{pid}:{int(sig)}")
        if kind == "foreign":
            self.foreign_signals.append((pid, int(sig)))
            return
        self.killed.append(pid)
        if sig == signal.SIGKILL and not self.unkillable:
            self.alive_extra.discard(pid)

    def reap_leader(self, p: FakeProc) -> int:
        if self.cgroup_tamper == "rename_away" and self.cgroup_path:
            os.rename(self.cgroup_path, f"{self.anchor}/moved-cgroup")  # still exists, elsewhere
        return p.reap()

    def read_mountinfo(self) -> bytes:
        raw = self.cluster.host_mountinfo()
        for i, mp in enumerate(self.extra_mounts):
            raw += b"%d 22 0:%d / %s rw - fuse.seaweedfs swfs rw\n" % (700 + i, 70 + i, mp.replace(b" ", b"\\040"))
        return raw

    def umount(self, mp: bytes) -> None:
        self.events.append("umount")
        if self.umount_fails:
            raise OSError(errno.EBUSY, "busy", mp)
        self.umounted.append(mp)
        self.extra_mounts = [x for x in self.extra_mounts if x != mp]
        for uid, hp in list(self.cluster.host_mounts.items()):
            if hp.encode() == mp:
                del self.cluster.host_mounts[uid]

    def _rows(self) -> dict[int, tuple[int, int, int, int]]:
        """The fake /proc right now (no side effects)."""
        table = {os.getpid(): (1, os.getpid(), os.getpid(), 1)}
        if 5555 in self.alive_extra and self.procs:
            # A setsid'd daemon reparented to us (child subreaper): found by ppid, own session.
            table[5555] = (os.getpid(), 5555, 5555, self.starttimes[5555])
        if self.ancestry == "acausal" and 5555 in self.alive_extra:
            self.foreign.setdefault(5600, 50)
            self.foreign_ppid[5600] = 5555
        for pid, start in self.foreign.items():
            if pid not in table:
                table[pid] = (self.foreign_ppid.get(pid, 1), 7777, 7777, start)  # unrelated session
        if self.leader_reaped_early and self.procs and self.procs[0].returncode is not None:
            # The reaped leader's number recycled: an unrelated session 4242 (not ours).
            table[6666] = (1, self.procs[0].pid, self.procs[0].pid, 600)
        return table

    def proc_table(self) -> dict[int, tuple[int, int, int]]:
        self.events.append("proc_table")
        self.table_calls += 1
        table = self._rows()
        if self.ancestry == "recycled_parent" and 5555 in self.alive_extra and self.procs:
            table[5600] = (5555, 7777, 7777, 150)  # snapshot: 5600 -> 5555 -> us
            self._recycle(5555)  # ... but 5555 exits right after its read
            self.foreign[5555], self.foreign[5600] = 120, 150  # a foreign 5555 forked 5600
            self.foreign_ppid[5600] = 5555
        hide = (self.scan_race == "unfrozen" and not (self.cg_frozen and self.group_stopped)) or (
            self.scan_race == "zombie" and self.table_calls <= 2
        )
        if hide:
            table.pop(5555, None)  # forked + exited around the listing: neither generation seen
        if self.pid_reuse == "snapshot" and 5555 in self.alive_extra:
            self._recycle(5555)  # the snapshot above is now stale
        return table

    def proc_link(self, pid: int) -> tuple[int, int] | None:
        row = self._rows().get(pid)
        return None if row is None else (row[0], row[3])

    def freeze_cgroup(self, cg: Any, frozen: bool) -> None:
        self.events.append(f"freeze:{int(frozen)}")
        expect(cg.fd_matches(), "freeze through the pinned cgroup")
        if frozen and self.freeze_fails:
            raise OSError(errno.EBUSY, "injected cgroup.freeze failure")
        self.cg_frozen = frozen

    def cgroup_procs(self, cg: Any) -> list[int]:
        self.events.append(f"cgroup_procs:frozen={int(self.cg_frozen)}")
        return list(self.cgroup_members)

    def unreaped_children(self, keep: int | None) -> list[int]:
        return self.zombies.pop(0) if self.zombies else []

    def ops(self) -> Any:
        m = self.m

        def spy_run_gate(*a: Any, **kw: Any) -> dict[str, Any]:
            self.events.append("run_gate")
            return m.run_gate(*a, **kw)

        return m.NodeOps(
            geteuid=lambda: 0,
            popen=self.popen,
            set_subreaper=lambda: setattr(self, "subreaper", True),
            read_mountinfo=self.read_mountinfo,
            umount=self.umount,
            proc_table=self.proc_table,
            pidfd_open=self.pidfd_open,
            proc_starttime=self.proc_starttime,
            pidfd_send_signal=self.pidfd_send_signal,
            proc_link=self.proc_link,
            freeze_cgroup=self.freeze_cgroup,
            cgroup_procs=self.cgroup_procs,
            unreaped_children=self.unreaped_children,
            killpg=self.killpg,
            reap=lambda _keep: None,
            peek_exit=lambda p: p.peek(),
            reap_leader=self.reap_leader,
            cgroup_root=self.cgroup_root,
            trust_anchor=self.anchor,
            detect_ip=lambda: "192.0.2.10",
            readyz=lambda _k, _c: True,
            make_api=lambda _k, _c: self.cluster,
            run_gate=spy_run_gate,
            term_timeout_s=1.0,
            kill_timeout_s=1.0,
            drain_timeout_s=5.0,
        )


def _node_bins(root: str) -> tuple[str, str]:
    b = pathlib.Path(root, "bin")
    c = pathlib.Path(root, "cni")
    b.mkdir()
    c.mkdir()
    for n in ("rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch"):
        (b / n).write_text("#!/bin/false\n", encoding="utf-8")
    for n in ("ptp", "host-local"):
        (c / n).write_text("#!/bin/false\n", encoding="utf-8")
    return str(b), str(c)


def run_node_local_scenario(m: Any, **knobs: Any) -> tuple[dict[str, Any], FakeNode, str]:
    with tempfile.TemporaryDirectory(prefix="rknl-") as anchor:
        os.chmod(anchor, 0o700)
        bins, cni = _node_bins(anchor)
        clock = FakeClock()
        cluster = FakeCluster(m, clock, **knobs.pop("cluster", {}))
        node = FakeNode(m, anchor, cluster, **knobs)
        work = f"{anchor}/work"
        args = m.parse_args([
            "--node-local", "--bin-dir", bins, "--cni-bin-dir", cni, "--work-dir", work,
            "--run-token", TOKEN, "--lease-window-s", "30",
        ])
        m.validate_cli_args(args)
        finalize_calls: list[bool] = []
        real_finalize = m.finalize_report

        def spy_finalize(report: dict[str, Any]) -> dict[str, Any]:
            # Every verdict computation in node-local mode must already see
            # the completed cleanup (no early verdict inside run_gate).
            finalize_calls.append(isinstance(report.get("node_local_cleanup"), dict))
            node.events.append("finalize")
            return real_finalize(report)

        real_mkdir, real_rmdir = os.mkdir, os.rmdir
        signal_at = knobs.get("signal_at")

        def rmdir_spy(path: Any, *, dir_fd: int | None = None) -> None:
            name = os.path.basename(str(path))
            if node.cgroup_tamper == "swap_at_rmdir" and name.startswith("rkswfs-"):
                parent = node.cgroup_root if dir_fd is None else f"/proc/self/fd/{dir_fd}"
                os.rename(f"{parent}/{name}", f"{node.anchor}/moved-cgroup")
                real_mkdir(f"{parent}/{name}", 0o755)  # an empty decoy under the same name
            real_rmdir(path, dir_fd=dir_fd)

        def mkdir_spy(path: Any, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
            real_mkdir(path, mode, dir_fd=dir_fd)
            name = str(path)
            if dir_fd is not None and (
                (signal_at == "run_dir_mkdir" and name.startswith(m.RUN_DIR_PREFIX))
                or (signal_at == "cgroup_mkdir" and name.startswith("rkswfs-"))
            ):
                m.SIGNALS.handle(signal.SIGTERM)  # created, handle not yet returned

        with mock.patch.object(m, "CLOCK", clock), mock.patch.object(m, "SLEEP", clock.sleep), mock.patch.object(
            m, "log", lambda _msg: None
        ), mock.patch.object(m, "SIGNALS", m.SignalGuard()), mock.patch.object(
            m, "finalize_report", spy_finalize
        ), mock.patch.object(m.os, "mkdir", mkdir_spy), mock.patch.object(m.os, "rmdir", rmdir_spy):
            report = m.run_node_local(args, m.load_versions(), node.ops())
        report["_test_cgroups_left"] = sorted(os.listdir(node.cgroup_root))
        left = sorted(os.listdir(work)) if os.path.isdir(work) else []
        report["_test"] = {"finalize_calls": finalize_calls, "work_left": left, "elapsed": clock.t - START}
    return report, node, work


def sc_node_local_happy(m: Any) -> None:
    report, node, work = run_node_local_scenario(m)
    expect(report.get("error") is None, f"unexpected error {report.get('error')}")
    expect(report["verdict"] == "PASS" and report["counts_for_gate"] is True, f"{report['verdict_reasons']}")
    expect(report["_test"]["work_left"] == [], f"run dir must be removed: {report['_test']['work_left']}")
    expect(report["_test"]["finalize_calls"] == [True], f"finalize exactly once, after cleanup: {report['_test']}")
    expect(node.subreaper is True, "child subreaper must be set")
    expect(node.events.index("run_gate") < node.events.index("proc_table") < node.events.index("finalize"), f"{node.events}")


def k_node_local_layout(m: Any) -> None:
    report, node, work = run_node_local_scenario(m)
    cmd = report["server_cmd"]
    expect(cmd[1:3] == ["server", "--single-node"], f"server subcommand must come first: {cmd[:4]}")
    bind = cmd[cmd.index("--bind-addr") + 1]
    expect(bind.startswith("0.0.0.0:"), f"API must listen beyond loopback: {bind}")
    for flag in ("--node-ip", "--advertise-host"):
        ip = cmd[cmd.index(flag) + 1]
        expect(not ip.startswith("127.") and ip != "0.0.0.0", f"{flag} must be non-loopback: {ip}")
    run_dir = report["run_dir"]
    expect(cmd[cmd.index("--data-dir") + 1] == f"{run_dir}/data", "data dir inside run dir")
    expect(report["kubelet_layout"]["registration_dir"] == f"{run_dir}/data/kubelet/plugins_registry", f"{report['kubelet_layout']}")
    expect(report["kubelet_layout"]["csi_dir"] == f"{run_dir}/data/kubelet/csi", "RustKube CSI target root")
    dss = [o for o in node.cluster.created_objs if o["kind"] == "DaemonSet"]
    paths = [v["hostPath"]["path"] for d in dss for v in d["spec"]["template"]["spec"]["volumes"] if "hostPath" in v]
    expect(not any(p.startswith("/var/lib/kubelet") or p == m.MOUNT_SOCKET_DIR for p in paths), f"no host-global kubelet paths: {paths}")
    expect(f"{run_dir}/data/kubelet/plugins_registry" in paths and f"{run_dir}/data/kubelet/csi" in paths, f"{paths}")
    node_ds = next(d for d in dss if d["metadata"]["name"].endswith("-node"))
    reg_env = {e["name"]: e.get("value") for e in node_ds["spec"]["template"]["spec"]["containers"][1]["env"]}
    expect(reg_env["DRIVER_REG_SOCK_PATH"] == f"{run_dir}/data/kubelet/plugins/{m.DRIVER_NAME}/csi.sock", f"{reg_env}")


def sc_node_local_early_exit(m: Any) -> None:
    report, node, _ = run_node_local_scenario(m, server_starts=False)
    expect("exited rc=1" in (report.get("error") or ""), f"dead server must be reported: {report.get('error')}")
    expect(report["_test"]["elapsed"] < 5.0, f"must not wait 120s on a dead process (waited {report['_test']['elapsed']}s)")
    expect(report["verdict"] == "FAIL" and report["_test"]["work_left"] == [], "fails and cleans up")


def sc_node_local_forced_kill(m: Any) -> None:
    report, node, _ = run_node_local_scenario(m, ignore_term=True)
    expect(report["node_local_cleanup"]["server"]["forced_kill"] is True, "server needed SIGKILL")
    expect("server needed SIGKILL" in report["node_local_cleanup"]["problems"], f"{report['node_local_cleanup']['problems']}")
    expect(all(report["criteria"][c]["ok"] for c in m.CRITERIA), "gate criteria themselves passed")
    expect(report["verdict"] == "FAIL" and report["counts_for_gate"] is False, "forced kill must revoke the verdict")


def sc_node_local_nonzero_exit(m: Any) -> None:
    report, _, _ = run_node_local_scenario(m, exit_code=3)
    expect(report["verdict"] == "FAIL" and report["counts_for_gate"] is False, "nonzero shutdown exit must fail")
    expect(any("exit code 3" in p for p in report["node_local_cleanup"]["problems"]), f"{report['node_local_cleanup']}")


def sc_node_local_descendant(m: Any) -> None:
    report, node, _ = run_node_local_scenario(m, descendant=True)
    expect(report["node_local_cleanup"]["descendants_left"] == [5555] and node.killed == [5555], f"{report['node_local_cleanup']}")
    expect(report["verdict"] == "FAIL" and report["counts_for_gate"] is False, "surviving descendants must fail")


def sc_node_local_cgroup_populated(m: Any) -> None:
    report, _, _ = run_node_local_scenario(m, populate_cgroup=True)
    cg = report["node_local_cleanup"]["cgroup"]
    expect(cg["populated"] is True, f"{cg}")
    expect(any("populated" in p for p in report["node_local_cleanup"]["problems"]), f"{report['node_local_cleanup']}")
    expect(report["verdict"] == "FAIL" and report["counts_for_gate"] is False, "populated cgroup must fail")


def sc_node_local_mount_detached(m: Any) -> None:
    report, node, _ = run_node_local_scenario(m, leftover_mount=True)
    expect(len(node.umounted) == 1, f"owned submount must be detached: {node.umounted}")
    expect(report["verdict"] == "PASS" and report["_test"]["work_left"] == [], f"{report['verdict_reasons']}")


def sc_node_local_mount_stuck(m: Any) -> None:
    report, node, _ = run_node_local_scenario(m, leftover_mount=True, umount_fails=True)
    rd = report["node_local_cleanup"]["run_dir"]
    expect(rd["removed"] is False and len(rd["mounts_left"]) == 1 and "refusing rmtree" in (rd["error"] or ""), f"{rd}")
    expect(len(report["_test"]["work_left"]) == 1, "run dir must be left in place under a live mount")
    expect(report["verdict"] == "FAIL" and report["counts_for_gate"] is False, "leftover run dir must fail")


def sc_node_local_sigterm(m: Any) -> None:
    def fire(c: FakeCluster) -> None:
        m.SIGNALS.handle(signal.SIGTERM)

    report, node, _ = run_node_local_scenario(m, cluster={"hooks": {"PersistentVolumeClaim": fire}})
    expect(report["cancelled"] == ["SIGTERM"] and report["verdict"] == "FAIL", f"{report.get('cancelled')}")
    expect(report["node_local_cleanup"]["clean"] is True, f"server + dirs still cleaned: {report['node_local_cleanup']}")
    expect(node.procs[0].signals == [signal.SIGTERM], "server stopped with SIGTERM")
    expect(report["_test"]["work_left"] == [], "run dir removed after cancellation")


# --- P1-14: trusted base, exclusive run dir, pinned identity ---------------------


def k_trusted_dirs(m: Any) -> None:
    with tempfile.TemporaryDirectory(prefix="rk-swfs-trust-") as anchor:
        os.chmod(anchor, 0o700)
        euid = os.geteuid()
        fd = m.open_trusted_dir(f"{anchor}/base", anchor=anchor, create_leaf=True, euid=euid)
        os.close(fd)
        expect(stat.S_IMODE(os.stat(f"{anchor}/base").st_mode) == 0o700, "base created 0700")
        os.mkdir(f"{anchor}/real", 0o700)
        os.symlink(f"{anchor}/real", f"{anchor}/link")
        expect_raises(m, lambda: m.open_trusted_dir(f"{anchor}/link/base", anchor=anchor, create_leaf=True, euid=euid), "symlink")
        expect_raises(m, lambda: m.open_trusted_dir(f"{anchor}/link", anchor=anchor, euid=euid), "symlink")
        os.mkdir(f"{anchor}/open", 0o700)
        os.chmod(f"{anchor}/open", 0o777)
        expect_raises(m, lambda: m.open_trusted_dir(f"{anchor}/open/base", anchor=anchor, create_leaf=True, euid=euid), "world-writable")
        os.mkdir(f"{anchor}/grp", 0o770)
        os.chmod(f"{anchor}/grp", 0o770)
        expect_raises(m, lambda: m.open_trusted_dir(f"{anchor}/grp", anchor=anchor, euid=euid), "group-writable")
        expect_raises(m, lambda: m.open_trusted_dir(f"{anchor}/base", anchor=anchor, euid=euid + 4242 if euid else 4242), "owned by uid")
        expect_raises(m, lambda: m.open_trusted_dir(f"{anchor}/missing/base", anchor=anchor, create_leaf=True, euid=euid), "does not exist")
        expect_raises(m, lambda: m.open_trusted_dir(f"{anchor}/base/../x", anchor=anchor, euid=euid), "unsafe")
    vt = "/var/tmp"
    if os.path.isdir(vt) and os.stat(vt).st_mode & stat.S_IWOTH:
        expect_raises(m, lambda: m.open_trusted_dir(f"{vt}/rk-swfs-never-created", create_leaf=True), "world-writable")
        expect(not os.path.exists(f"{vt}/rk-swfs-never-created"), "nothing may be created under an untrusted base")


def k_run_dir_identity(m: Any) -> None:
    with tempfile.TemporaryDirectory(prefix="rk-swfs-trust-") as anchor:
        os.chmod(anchor, 0o700)
        base_fd = m.open_trusted_dir(f"{anchor}/base", anchor=anchor, create_leaf=True, euid=os.geteuid())
        try:
            rd = m.acquire_run_dir(f"{anchor}/base", base_fd)
            expect(rd.name.startswith(m.RUN_DIR_PREFIX) and rd.intact(), "fresh run dir")
            expect(stat.S_IMODE(os.stat(rd.path).st_mode) == 0o700, "run dir 0700")
            # Swap the run dir for an impostor: removal must refuse and touch neither.
            os.rename(rd.path, f"{anchor}/base/moved")
            os.mkdir(rd.path, 0o700)
            pathlib.Path(rd.path, "keep").write_text("x", encoding="utf-8")
            res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)
            expect(res["removed"] is False and "identity" in (res["error"] or ""), f"{res}")
            expect(os.path.exists(f"{rd.path}/keep") and os.path.isdir(f"{anchor}/base/moved"), "impostor + original untouched")
            os.rename(rd.path, f"{anchor}/base/impostor")
            os.symlink(f"{anchor}/base/moved", rd.path)
            res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)
            expect(res["removed"] is False and os.path.isdir(f"{anchor}/base/moved"), "symlinked run dir never followed")
            os.unlink(rd.path)
            os.rename(f"{anchor}/base/moved", rd.path)
            pathlib.Path(rd.path, "data").mkdir()
            res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)
            expect(res["removed"] is True and not os.path.exists(rd.path), f"own run dir removed: {res}")
            rd.close_dir()
            expect(m.remove_run_dir(None, lambda: b"", lambda _mp: None)["removed"] is False, "never-created dir is not removed")
            taken = m.RUN_DIR_PREFIX + "aa" * m.RUN_DIR_TOKEN_BYTES
            os.mkdir(f"{anchor}/base/{taken}", 0o700)
            with mock.patch.object(m.secrets, "token_hex", side_effect=["aa" * m.RUN_DIR_TOKEN_BYTES, "bb" * m.RUN_DIR_TOKEN_BYTES]):
                rd2 = m.acquire_run_dir(f"{anchor}/base", base_fd)
            expect(rd2.name == m.RUN_DIR_PREFIX + "bb" * m.RUN_DIR_TOKEN_BYTES, f"a pre-existing dir must never be adopted: {rd2.name}")
            res = m.remove_run_dir(rd2, lambda: b"", lambda _mp: None)
            rd2.close_dir()
            expect(res["removed"] is True and os.path.isdir(f"{anchor}/base/{taken}"), "only our own dir is removed")
            rd3 = m.acquire_run_dir(f"{anchor}/base", base_fd)
            res = m.remove_run_dir(rd3, lambda: b"garbage", lambda _mp: None)
            rd3.close_dir()
            expect(res["removed"] is False and "VerificationError" in (res["error"] or ""), f"malformed mountinfo fails closed: {res}")
        finally:
            os.close(base_fd)


def k_descendants(m: Any) -> None:
    table = {
        100: (1, 100, 100),  # us
        200: (100, 200, 200),  # our child
        300: (200, 300, 300),  # grandchild
        400: (1, 4242, 4242),  # in the server's session (reparented to init)
        500: (1, 500, 500),  # unrelated
        600: (999, 600, 600),  # parent unknown
    }
    expect(m.find_descendants(table, 100, 4242) == [200, 300, 400], f"{m.find_descendants(table, 100, 4242)}")
    with tempfile.TemporaryDirectory(prefix="rk-swfs-proc-") as d:
        os.mkdir(f"{d}/77")
        pathlib.Path(d, "77", "stat").write_bytes(b"77 (we) ird) S 5 6 7 0 -1\n")
        os.mkdir(f"{d}/self")
        expect(m.read_proc_table(d) == {77: (5, 6, 7, None)}, "comm with ') ' parsed from the last ')'")
        fields = " ".join(str(i) for i in range(4, 52))  # fields 4.. ; field 22 (starttime) == 22
        pathlib.Path(d, "77", "stat").write_bytes(f"77 (a) b) S {fields}\n".encode())
        expect(m.read_proc_table(d) == {77: (4, 5, 6, 22)}, f"starttime is field 22: {m.read_proc_table(d)}")


# --- CLI / manifests -------------------------------------------------------------


def k_cli_node_local(m: Any) -> None:
    bad = (
        ["--node-local", "--bin-dir", "/b", "--cni-bin-dir", "/c", "--kubelet-root-dir", "/var/lib/kubelet"],
        ["--node-local", "--bin-dir", "/b", "--cni-bin-dir", "/c", "--work-dir", "/a/../b"],
    )
    for argv in bad:
        expect_raises(m, lambda a=argv: m.validate_cli_args(m.parse_args(a)), "")
    ok = m.parse_args(["--node-local", "--bin-dir", "/b", "--cni-bin-dir", "/c"])
    m.validate_cli_args(ok)
    expect(ok.work_dir == m.DEFAULT_WORK_DIR and not ok.work_dir.startswith("/var/tmp") and not ok.work_dir.startswith("/tmp"), "trusted default base")


# ---------------------------------------------------------------------------
# Astra R2 P1-1..P1-14 tests
# ---------------------------------------------------------------------------


def k_r2_p1_1_unix_socket_limit(m: Any) -> None:
    """Default sockets < 100B, real AF_UNIX bind at 107B works, > 107B exits 2."""
    sample_run = f"{m.DEFAULT_WORK_DIR}/{m.RUN_DIR_PREFIX}{'0' * (m.RUN_DIR_TOKEN_BYTES * 2)}"
    socks = m.validate_socket_paths(m.node_local_layout(sample_run), f"{sample_run}/rt/rt.sock")
    for label, path in socks.items():
        n = len(os.fsencode(path))
        expect(n < 100 and n <= m.UNIX_PATH_MAX, f"default {label} {path!r} is {n}B (want < 100B)")
    # Real AF_UNIX socket bind test at exact 107-byte boundary vs 108 bytes.
    with tempfile.TemporaryDirectory(prefix="rkux-") as td:
        pad_len = m.UNIX_PATH_MAX - len(os.fsencode(td)) - 2  # '/' + 's'
        expect(pad_len > 0, f"tempdir {td} too long for 107B bind test")
        p107 = f"{td}/{'a' * pad_len}s"
        expect(len(os.fsencode(p107)) == m.UNIX_PATH_MAX, f"len={len(os.fsencode(p107))}")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.bind(p107)
        finally:
            s.close()
        os.unlink(p107)
        p108 = p107 + "x"
        expect(len(os.fsencode(p108)) == m.UNIX_PATH_MAX + 1, "want 108B")
        s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            try:
                s2.bind(p108)
            except OSError:
                pass
            else:
                raise AssertionError("Linux AF_UNIX bind unexpectedly accepted 108-byte path")
        finally:
            s2.close()
    # Exact 107 vs 108 validation in validate_socket_paths.
    reg_suffix = f"/data/kubelet/plugins_registry/{m.DRIVER_NAME}-reg.sock"
    run_107 = "/" + "a" * (m.UNIX_PATH_MAX - len(reg_suffix) - 1)
    m.validate_socket_paths(m.node_local_layout(run_107), f"{run_107}/rt/rt.sock")
    run_108 = run_107 + "b"
    expect_raises(m, lambda: m.validate_socket_paths(m.node_local_layout(run_108), f"{run_108}/rt/rt.sock"), "AF_UNIX")
    # Overlong custom --work-dir or --kubelet-root-dir fails cleanly with exit 2 in main().
    long_wd = "/" + "w" * 50
    with mock.patch.object(m, "log", lambda _msg: None):
        rc1 = m.main(["--node-local", "--bin-dir", "/b", "--cni-bin-dir", "/c", "--work-dir", long_wd])
        rc2 = m.main(["--kubeconfig", "/k", "--kubelet-root-dir", "/" + "k" * 80])
    expect(rc1 == 2, f"overlong --work-dir must exit 2, got {rc1}")
    expect(rc2 == 2, f"overlong --kubelet-root-dir must exit 2, got {rc2}")


def k_r2_p1_2_canonical_paths(m: Any) -> None:
    """Reject non-canonical `//` paths everywhere so mountinfo matching never drifts."""
    for bad_wd in ("//var/lib/rkcsi", "/var//lib/rkcsi", "/var/lib/rkcsi//", "///var/lib/rkcsi"):
        expect_raises(
            m,
            lambda w=bad_wd: m.validate_cli_args(m.parse_args(["--node-local", "--bin-dir", "/b", "--cni-bin-dir", "/c", "--work-dir", w])),
            "//",
        )
    expect_raises(
        m,
        lambda: m.validate_cli_args(m.parse_args(["--kubeconfig", "/k", "--kubelet-root-dir", "//var/lib/kubelet"])),
        "//",
    )
    ok = m.parse_args(["--node-local", "--bin-dir", "/b", "--cni-bin-dir", "/c", "--work-dir", "/var/lib/rkcsi/"])
    m.validate_cli_args(ok)
    expect(ok.work_dir == "/var/lib/rkcsi", f"single trailing slash should normalize: {ok.work_dir!r}")
    es = m.parse_mountinfo(b"1 1 0:1 / /var/lib/rkcsi/r-1 rw - x x rw\n")
    expect_raises(m, lambda: m.mounts_beneath(es, b"//var/lib/rkcsi/r-1"), "non-canonical")
    expect_raises(m, lambda: m.mounts_beneath(es, b"/var//lib/rkcsi/r-1"), "non-canonical")
    with tempfile.TemporaryDirectory(prefix="rk-can-") as anchor:
        os.chmod(anchor, 0o700)
        expect_raises(m, lambda: m.open_trusted_dir(f"//{anchor.lstrip('/')}/base", anchor=anchor, create_leaf=True), "//")
        base_fd = m.open_trusted_dir(f"{anchor}/base", anchor=anchor, create_leaf=True, euid=os.geteuid())
        try:
            expect_raises(m, lambda: m.acquire_run_dir(f"//{anchor.lstrip('/')}/base", base_fd), "//")
        finally:
            os.close(base_fd)


def k_r2_p1_3_group_writable_ancestor(m: Any) -> None:
    """Non-leaf ancestors must also reject group-writable (mode & 0o022 != 0)."""
    with tempfile.TemporaryDirectory(prefix="rk-anc-") as anchor:
        os.chmod(anchor, 0o700)
        euid = os.geteuid()
        anc = f"{anchor}/grp_anc"
        os.mkdir(anc, 0o700)
        os.chmod(anc, 0o770)
        os.mkdir(f"{anc}/base", 0o700)
        os.chmod(f"{anc}/base", 0o700)
        expect_raises(m, lambda: m.open_trusted_dir(f"{anc}/base", anchor=anchor, euid=euid), "group-writable")
        expect_raises(
            m,
            lambda: m.open_trusted_dir(f"{anc}/newleaf", anchor=anchor, create_leaf=True, euid=euid),
            "group-writable",
        )
        expect(not os.path.exists(f"{anc}/newleaf"), "nothing created under group-writable ancestor")


def k_r2_p1_3_run_dir_lstat_and_mnt_id(m: Any) -> None:
    """lstat + pinned FD + mnt_id verified before launch, unmount, and deletion."""
    with tempfile.TemporaryDirectory(prefix="rk-pin-") as anchor:
        os.chmod(anchor, 0o700)
        base = f"{anchor}/base"
        base_fd = m.open_trusted_dir(base, anchor=anchor, create_leaf=True, euid=os.geteuid())
        rd = m.acquire_run_dir(base, base_fd)
        try:
            expect(rd.intact(), "fresh pinned run dir must be intact")
            # 1. Ancestor rename: base_fd still sees original rd.name, but lstat(rd.path) differs!
            os.rename(base, f"{anchor}/base_moved")
            os.mkdir(base, 0o700)
            os.mkdir(rd.path, 0o700)
            expect(not rd.intact(), "ancestor rename must break intact() via lstat check")
            umounts: list[bytes] = []
            res = m.remove_run_dir(
                rd,
                lambda: f"10 1 0:1 / {rd.path}/sub rw - tmpfs t rw\n".encode(),
                lambda mp: umounts.append(mp),
            )
            expect(res["removed"] is False and umounts == [] and "identity" in (res["error"] or ""), f"must refuse umount/rm: {res}")
            expect(os.path.isdir(rd.path), "replacement dir untouched")
            os.rmdir(rd.path)
            os.rmdir(base)
            os.rename(f"{anchor}/base_moved", base)
            expect(rd.intact(), "restored dir intact again")

            # 2. mnt_id mismatch on live path (simulated overmount of same inode).
            real_mnt_id = m.fd_mnt_id

            def fake_overmount(fd: int) -> int:
                return real_mnt_id(fd) if fd in (rd.base_fd, rd.dir_fd) else rd.mnt_id + 99

            with mock.patch.object(m, "fd_mnt_id", fake_overmount):
                expect(not rd.intact(), "mnt_id mismatch must fail intact()")
                res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)
                expect(res["removed"] is False and "identity" in (res["error"] or ""), f"overmount refused: {res}")

            # 3. Swap between initial intact() and umount(mp) inside remove_run_dir.
            umounts.clear()

            def swap_during_mountinfo() -> bytes:
                os.rename(rd.path, f"{base}/moved_mid")
                os.mkdir(rd.path, 0o700)
                return f"10 1 0:1 / {rd.path}/sub rw - tmpfs t rw\n".encode()

            res = m.remove_run_dir(rd, swap_during_mountinfo, lambda mp: umounts.append(mp))
            expect(res["removed"] is False and umounts == [] and "umount" in (res["error"] or ""), f"{res}")
            os.rmdir(rd.path)
            os.rename(f"{base}/moved_mid", rd.path)
            res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)
            expect(res["removed"] is True, f"final cleanup: {res}")
        finally:
            rd.close()

    # 4. Pre-launch intact() check prevents starting server in a swapped run dir.
    with tempfile.TemporaryDirectory(prefix="rknl-") as anchor:
        os.chmod(anchor, 0o700)
        bins, cni = _node_bins(anchor)
        clock = FakeClock()
        cluster = FakeCluster(m, clock)
        node = FakeNode(m, anchor, cluster)
        work = f"{anchor}/work"

        def swap_before_launch() -> str:
            os.rename(work, f"{anchor}/work_orig")
            os.mkdir(work, 0o700)
            return "192.0.2.10"

        ops = node.ops()
        ops.detect_ip = swap_before_launch
        args = m.parse_args(["--node-local", "--bin-dir", bins, "--cni-bin-dir", cni, "--work-dir", work, "--run-token", TOKEN, "--lease-window-s", "30"])
        m.validate_cli_args(args)
        with mock.patch.object(m, "CLOCK", clock), mock.patch.object(m, "SLEEP", clock.sleep), mock.patch.object(
            m, "log", lambda _msg: None
        ), mock.patch.object(m, "SIGNALS", m.SignalGuard()):
            report = m.run_node_local(args, m.load_versions(), ops)
        expect(node.procs == [], f"server must never launch if run dir identity changed: {node.procs}")
        expect(report["verdict"] == "FAIL" and "before server launch" in (report.get("error") or ""), f"{report.get('error')}")


def k_r2_p1_4_pinned_cgroup(m: Any) -> None:
    """OwnedCgroup pins open dir_fd (CLOEXEC) and never reads/kills/rmdirs a replacement."""
    with tempfile.TemporaryDirectory(prefix="rk-cg-") as root:
        os.chmod(root, 0o700)
        cg = m.create_owned_cgroup(root, "rkswfs-pin1")
        try:
            expect(cg.dir_fd >= 0 and not os.get_inheritable(cg.dir_fd), "cgroup dir_fd must be open and CLOEXEC")
            expect(cg.intact(), "fresh cgroup intact")
            # Original cgroup is populated and has cgroup.kill.
            pathlib.Path(cg.path, "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
            pathlib.Path(cg.path, "cgroup.kill").write_text("", encoding="ascii")
            # Attacker moves original aside and plants a replacement cgroup at cg.path.
            orig_moved = f"{root}/orig_moved"
            os.rename(cg.path, orig_moved)
            os.mkdir(cg.path, 0o755)
            pathlib.Path(cg.path, "cgroup.events").write_text("populated 0\nfrozen 0\n", encoding="ascii")
            pathlib.Path(cg.path, "cgroup.kill").write_text("", encoding="ascii")
            expect(not cg.intact(), "swapped cgroup must fail intact()")
            # Reading cgroup.events strictly via pinned dir_fd sees original (populated=True), NOT replacement!
            expect(m.cgroup_populated(cg) is True, "cgroup_populated must read through pinned dir_fd")
            # Writing cgroup.kill strictly via pinned dir_fd writes original, NEVER replacement!
            m.cgroup_kill(cg)
            expect(pathlib.Path(orig_moved, "cgroup.kill").read_text(encoding="ascii") == "1", "original cgroup killed via dir_fd")
            expect(pathlib.Path(cg.path, "cgroup.kill").read_text(encoding="ascii") == "", "replacement cgroup must NEVER be killed")
            # node_local_cleanup refuses rmdir on replacement cgroup and reports unclean.
            os.unlink(f"{cg.path}/cgroup.events")
            os.unlink(f"{cg.path}/cgroup.kill")
            pathlib.Path(orig_moved, "cgroup.events").write_text("populated 0\nfrozen 0\n", encoding="ascii")  # kill worked
            ops = m.NodeOps(
                reap=lambda _keep: None,
                proc_table=lambda: {os.getpid(): (1, os.getpid(), os.getpid())},
                getpid=os.getpid,
                freeze_cgroup=lambda _cg, _frozen: None,  # a plain dir: no cgroup.freeze
                cgroup_procs=lambda _cg: [],
                unreaped_children=lambda _keep: [],
                drain_timeout_s=0.1,
            )
            cln = m.node_local_cleanup(None, None, cg, False, ops)
            expect(os.path.isdir(cg.path), "replacement cgroup dir must NOT be rmdir'd")
            expect(cln["cgroup"]["removed"] is False and cln["clean"] is False, f"{cln}")
            expect(any("identity" in p for p in cln["problems"]), f"{cln['problems']}")
            expect(cg.dir_fd == -1, "cgroup dir_fd must be closed by cleanup")
        finally:
            cg.close()
        # Verify mnt_id mismatch on OwnedCgroup.intact().
        cg2 = m.create_owned_cgroup(root, "rkswfs-pin2")
        try:
            real_mnt = m.fd_mnt_id
            with mock.patch.object(m, "fd_mnt_id", lambda fd: real_mnt(fd) if fd == cg2.dir_fd else cg2.mnt_id + 7):
                expect(not cg2.intact(), "mnt_id mismatch must fail cgroup intact()")
        finally:
            cg2.close()


def k_r2_p1_5_probe_private_tmpdir(m: Any) -> None:
    """Probe and write scripts use private mktemp -d under $TMPDIR, never /tmp/b or /tmp/h."""
    expect("/tmp/b" not in m.FILER_PROBE_SCRIPT and "/tmp/h" not in m.FILER_PROBE_SCRIPT, "no /tmp/b or /tmp/h in probe")
    expect("/tmp/b" not in m.FILER_WRITE_SCRIPT and "/tmp/h" not in m.FILER_WRITE_SCRIPT, "no /tmp/b or /tmp/h in write")
    with tempfile.TemporaryDirectory(prefix="rk-p15-") as td:
        scratch = pathlib.Path(td, "scratch")
        scratch.mkdir()
        seen_req = pathlib.Path(td, "req.bin")
        stub_wget = pathlib.Path(td, "wget")
        stub_wget.write_text(
            "#!/bin/sh\n"
            'out=""; for a in "$@"; do case "$prev" in -O) out="$a";; esac; prev="$a"; done\n'
            'case "$out" in /tmp/b|/tmp/h) exit 99;; esac\n'
            'printf ok > "$out"; echo "  HTTP/1.1 200 OK" >&2; exit 0\n',
            encoding="utf-8",
        )
        stub_wget.chmod(0o755)
        stub_nc = pathlib.Path(td, "nc")
        stub_nc.write_text(
            "#!/bin/sh\n"
            f'cat > "{seen_req}"\n'
            'printf "HTTP/1.1 201 Created\\r\\nContent-Length: 0\\r\\n\\r\\n"\n',
            encoding="utf-8",
        )
        stub_nc.chmod(0o755)
        env_p = dict(os.environ, PATH=f"{td}:{os.environ.get('PATH', '')}", TMPDIR=str(scratch), RK_SWFS_FILER_URLS="http://f/x")
        p1 = subprocess.run(["sh", "-c", m.FILER_PROBE_SCRIPT], capture_output=True, text=True, env=env_p, check=False)
        expect(p1.returncode == 0, f"probe failed: {p1.stderr}")
        expect(list(scratch.iterdir()) == [], f"probe left temp dirs behind: {list(scratch.iterdir())}")
        env_w = dict(
            os.environ,
            PATH=f"{td}:{os.environ.get('PATH', '')}",
            TMPDIR=str(scratch),
            RK_SWFS_FILER_ADDR="10.96.0.4:8888",
            RK_SWFS_FILER_PATH="/rk-swfs-sentinel-0123456789/sentinel.bin",
            RK_SWFS_FILER_DATA="cafebabe1234",
        )
        p2 = subprocess.run(["sh", "-c", m.FILER_WRITE_SCRIPT], capture_output=True, text=True, env=env_w, check=False)
        expect(p2.returncode == 0, f"write failed: {p2.stderr}")
        expect(list(scratch.iterdir()) == [], f"write left temp dirs behind: {list(scratch.iterdir())}")
        res = m.parse_filer_probe(p2.stdout, 1)
        expect(m.evaluate_filer_written(res[0], "sentinel")["http"] == 201, f"write parse {res}")
        req = seen_req.read_bytes()
        expect(b"PUT /rk-swfs-sentinel-0123456789/sentinel.bin HTTP/1.0\r\n" in req and req.endswith(b"\r\n\r\ncafebabe1234"), f"{req!r}")


def sc_r2_p1_6_interrupted_creates_reconciled(m: Any) -> None:
    """Interrupted creates (after server commit, before return) are reconciled and cleaned."""
    # 1. Namespace create commits, then SIGTERM/Cancelled fires before return.
    def interrupt_ns(c: FakeCluster) -> None:
        raise m.Cancelled("SIGTERM")

    report, cl = run_scenario(m, hooks={"Namespace": interrupt_ns})
    expect(report["criteria"]["teardown_clean"]["ok"] is True, f"ns reconcile failed: {report['teardown']}")
    expect(cl.token_objects() == [], f"interrupted namespace leaked: {cl.token_objects()}")
    expect(any(r.startswith("Namespace/") for r in report["teardown"]["reconciled"]), f"{report['teardown']}")

    # 2. CSIDriver create commits, then transport error hits before return.
    def drop_after_csidriver(c: FakeCluster) -> None:
        raise m.ApiError(500, "Unknown", "connection reset by peer")

    report, cl = run_scenario(m, hooks={"CSIDriver": drop_after_csidriver})
    expect(report["criteria"]["teardown_clean"]["ok"] is True, f"csidriver reconcile failed: {report['teardown']}")
    expect(cl.token_objects() == [], f"interrupted CSIDriver leaked: {cl.token_objects()}")
    expect("CSIDriver/seaweedfs-csi-driver" in report["teardown"]["reconciled"], f"{report['teardown']}")

    # 3. StorageClass create commits, then Cancelled fires before return.
    report, cl = run_scenario(m, hooks={"StorageClass": lambda _c: (_ for _ in ()).throw(m.Cancelled("SIGTERM"))})
    expect(report["criteria"]["teardown_clean"]["ok"] is True and cl.token_objects() == [], f"sc leaked: {cl.token_objects()}")
    expect(any(r.startswith("StorageClass/") for r in report["teardown"]["reconciled"]), f"{report['teardown']}")

    # 4. PVC create commits (and provisions PV), then transport error hits before return.
    report, cl = run_scenario(m, hooks={"PersistentVolumeClaim": lambda _c: (_ for _ in ()).throw(m.ApiError(500, "Unknown", "eof"))})
    expect(report["criteria"]["teardown_clean"]["ok"] is True, f"pvc reconcile failed: {report['teardown']}")
    expect(cl.token_objects() == [] and cl.pvs() == [], f"pvc/pv leaked: {cl.token_objects()} {cl.pvs()}")
    expect(bool(report["teardown"].get("adopted_pvc_uid")), f"expected adopted_pvc_uid: {report['teardown']}")

    # 5. Foreign object at pending path is NEVER deleted by reconciliation.
    clock = FakeClock()
    cl2 = FakeCluster(m, clock)
    n = names_for(m)
    foreign_sc = cl2.put_foreign({"kind": "StorageClass", "metadata": {"name": n.storage_class, "labels": {"owner": "other"}}, "provisioner": "other.csi"})
    ledger = m.OwnershipLedger(TOKEN)
    ledger.mark_pending(m.build_storage_class(n))
    td = m.teardown(cl2, ledger, n, m.RunState(), timeout_s=30.0, clock=clock, sleep=clock.sleep)
    expect(foreign_sc in cl2.objs and foreign_sc not in cl2.deletes, "foreign object must survive pending reconcile")
    expect(td["clean"] is True, f"{td}")


def sc_r2_p1_7_pvc_adoption_gated(m: Any) -> None:
    """PVC adoption only runs if PVC creation was attempted AND Namespace UID matches."""
    n = names_for(m)
    # Case A: Run fails before PVC creation is ever attempted; a planted PVC must NOT be adopted or deleted.
    def plant_pvc(c: FakeCluster) -> None:
        pvc = m.build_pvc(n, "1Gi")
        pvc["metadata"]["uid"] = "planted-pvc-uid"
        c.objs[pvc_path(m)] = pvc

    report, cl = run_scenario(m, register=False, hooks={"StorageClass": plant_pvc})
    expect("adopted_pvc_uid" not in report["teardown"], f"must not adopt unattempted PVC: {report['teardown']}")
    expect(pvc_path(m) not in cl.deletes, f"must not DELETE unattempted PVC: {cl.deletes}")

    # Case B: PVC was attempted & interrupted, but Namespace was replaced with a DIFFERENT UID!
    clock = FakeClock()
    cl2 = FakeCluster(m, clock)
    ns_created = cl2.create(m.build_namespace(n))
    ledger = m.OwnershipLedger(TOKEN)
    ledger.record(ns_created)
    pvc = m.build_pvc(n, "1Gi")
    pvc["metadata"]["uid"] = "pvc-in-replaced-ns"
    cl2.objs[pvc_path(m)] = pvc
    # Replace Namespace with same labels but a new UID!
    cl2.replace_same_labels(m.object_path("Namespace", n.namespace))
    st = m.RunState(pvc_create_attempted=True)
    td = m.teardown(cl2, ledger, n, st, timeout_s=30.0, clock=clock, sleep=clock.sleep)
    expect("adopted_pvc_uid" not in td, f"must not adopt PVC from replaced Namespace: {td}")
    expect(pvc_path(m) not in cl2.deletes, f"must not delete PVC in replaced Namespace: {cl2.deletes}")
    expect(any("PersistentVolumeClaim" in s for s in td["skipped_foreign"]), f"{td}")
    expect(td["clean"] is False, f"{td}")

    # Case C: Recorded PVC UID, but Namespace was replaced before teardown.
    st2 = m.RunState(pvc_uid="pvc-in-replaced-ns", pvc_create_attempted=True)
    td2 = m.teardown(cl2, ledger, n, st2, timeout_s=30.0, clock=clock, sleep=clock.sleep)
    expect(pvc_path(m) not in cl2.deletes, f"must not delete PVC after Namespace UID changed: {cl2.deletes}")
    expect(td2["clean"] is False, f"{td2}")


def sc_r2_p1_8_late_pv_after_namespace_delete(m: Any) -> None:
    """A late-created PV appearing during/after Namespace deletion is caught and deleted."""
    n = names_for(m)
    holder: dict[str, str] = {}

    def record_pvc_uid(c: FakeCluster) -> None:
        holder["pvc_uid"] = c.objs[pvc_path(m)]["metadata"]["uid"]

    def spawn_late_pv(c: FakeCluster) -> None:
        if holder.get("pvc_uid") and not holder.get("spawned"):
            holder["spawned"] = "1"
            pv_name = "pvc-late-inflight"
            c.objs[m.object_path("PersistentVolume", pv_name)] = {
                "kind": "PersistentVolume",
                "metadata": {"name": pv_name, "uid": "uid-late-pv"},
                "spec": {
                    "csi": {"driver": m.DRIVER_NAME, "volumeHandle": pv_name},
                    "storageClassName": n.storage_class,
                    "persistentVolumeReclaimPolicy": "Delete",
                    "claimRef": {"namespace": n.namespace, "name": n.pvc, "uid": holder["pvc_uid"]},
                },
                "status": {"phase": "Available"},
            }

    clock = FakeClock()
    cl = FakeCluster(m, clock, bind=False, reclaim=False, hooks={"PersistentVolumeClaim": record_pvc_uid}, delete_hooks={"Namespace": spawn_late_pv})
    report, cl = run_scenario(m, cl)
    expect(holder.get("spawned") == "1", "late PV hook must have fired")
    expect("pvc-late-inflight" in report["teardown"].get("late_pvs_found", []), f"late PV missed: {report['teardown']}")
    expect(cl.pvs() == [], f"late PV leaked: {cl.pvs()}")
    expect(report["criteria"]["teardown_clean"]["ok"] is True, f"{report['teardown']}")


def sc_r2_p1_9_va_disappearance(m: Any) -> None:
    """VolumeAttachment must actually disappear (not merely status.attached=false) in unpublish and teardown."""
    # Case A: Pod delete sets status.attached=False but leaves VA object behind.
    report, _ = run_scenario(m, detach_mode="keep_false")
    expect(report["criteria"]["writer_payload"]["ok"] is False, "attached=false lingering VA must fail writer unpublish")
    expect(report["teardown"].get("volume_attachments_gone") is False, f"teardown must detect lingering VA: {report['teardown']}")
    expect(report["criteria"]["teardown_clean"]["ok"] is False, "teardown cannot be clean with lingering VA")
    expect(report["counts_for_gate"] is False, "lingering VA must not earn gate credit")

    # Case B: Teardown alone with a lingering VolumeAttachment (attached=False).
    clock = FakeClock()
    cl = FakeCluster(m, clock)
    n = names_for(m)
    ledger = m.OwnershipLedger(TOKEN)
    ledger.record(cl.create(m.build_namespace(n)))
    ledger.record(cl.create(m.build_csidriver(n)))
    cl.objs[m.object_path("VolumeAttachment", "csi-leftover-va")] = {
        "kind": "VolumeAttachment",
        "metadata": {"name": "csi-leftover-va", "uid": "va-1"},
        "spec": {"attacher": m.DRIVER_NAME, "nodeName": NODE, "source": {"persistentVolumeName": "pv-1"}},
        "status": {"attached": False},
    }
    td = m.teardown(cl, ledger, n, m.RunState(), timeout_s=5.0, clock=clock, sleep=clock.sleep, budget_s=15.0)
    expect(td.get("volume_attachments_gone") is False and td["clean"] is False, f"lingering VA must fail teardown: {td}")


def sc_r2_p1_10_timeout_expired_retried(m: Any) -> None:
    """subprocess.TimeoutExpired is retried by with_retries so CSIDriver cleanup succeeds."""
    attempts = {"n": 0}

    def flaky_timeout() -> str:
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise subprocess.TimeoutExpired(["kubectl"], 30.0)
        return "ok"

    expect(m.with_retries(flaky_timeout, sleep=lambda _s: None) == "ok" and attempts["n"] == 3, "TimeoutExpired retried")

    clock = FakeClock()
    cl = FakeCluster(m, clock)
    cl.timeout_plan.append(["delete", r"/apis/storage\.k8s\.io/v1/csidrivers/", 2])
    cl.delete_hooks["Namespace"] = lambda c: c.timeout_plan.append(["get", r"/apis/storage\.k8s\.io/v1/csidrivers/", 1])
    report, cl = run_scenario(m, cl)
    expect(report["passed"] is True and report["criteria"]["teardown_clean"]["ok"] is True, f"CSIDriver timeout must retry: {report.get('teardown')}")
    expect(cl.token_objects() == [], f"CSIDriver abandoned after timeout: {cl.token_objects()}")


def k_r2_p1_11_strict_teardown_deadline(m: Any) -> None:
    """Teardown strictly enforces budget_s on subprocess timeouts, retry sleeps, and loop exit."""
    # 1. KubectlApi passes remaining timeout_s to runner and caps --request-timeout.
    seen_kw: list[tuple[list[str], float]] = []

    def cap_runner(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        seen_kw.append((argv, kw["timeout"]))
        return subprocess.CompletedProcess(argv, 0, "{}", "")

    api = m.KubectlApi("kubectl", "/kc", runner=cap_runner, request_timeout_s=30)
    api.get("/api/v1/namespaces/x", timeout_s=4.5)
    expect(seen_kw[-1][1] == 4.5 and "--request-timeout=4s" in seen_kw[-1][0], f"timeout cap failed: {seen_kw[-1]}")

    # 2. with_retries clamps backoff sleep to remaining deadline.
    clock = FakeClock()
    t0 = clock.t
    sleeps: list[float] = []

    def rec_sleep(dt: float) -> None:
        sleeps.append(dt)
        clock.sleep(dt)

    try:
        m.with_retries(
            lambda: (_ for _ in ()).throw(m.ApiError(503, "ServiceUnavailable", "x")),
            attempts=5,
            sleep=rec_sleep,
            deadline=t0 + 1.5,
            clock=clock,
        )
    except m.VerificationError:
        pass
    else:
        raise AssertionError("with_retries must stop at deadline")
    expect(clock.t <= t0 + 1.5 + 1e-6, f"retry sleep overshot deadline: elapsed={clock.t - t0}, sleeps={sleeps}")
    expect(sleeps == [1.0, 0.5], f"expected clamped sleeps [1.0, 0.5], got {sleeps}")

    # 3. Full teardown with tight budget_s: zero calls/sleeps past deadline, unresolved items marked unclean.
    clock2 = FakeClock()
    start2 = clock2.t
    cl = FakeCluster(m, clock2)
    n = names_for(m)
    ledger = m.OwnershipLedger(TOKEN)
    ledger.record(cl.create(m.build_namespace(n)))
    ledger.record(cl.create(m.build_csidriver(n)))
    ledger.record(cl.create(m.build_storage_class(n)))
    cl.fail_plan.append(["delete", ".*", 503, -1])
    cl.timeouts_seen.clear()
    calls_after_deadline: list[tuple[str, str, float]] = []
    orig_get = cl.get
    orig_del = cl.delete
    budget = 6.0
    deadline = start2 + budget

    def spy_get(path: str, *, timeout_s: float | None = None) -> tuple[int, Any]:
        if clock2.t >= deadline:
            calls_after_deadline.append(("get", path, clock2.t - start2))
        return orig_get(path, timeout_s=timeout_s)

    def spy_del(path: str, uid: str, *, timeout_s: float | None = None) -> int:
        if clock2.t >= deadline:
            calls_after_deadline.append(("delete", path, clock2.t - start2))
        return orig_del(path, uid, timeout_s=timeout_s)

    cl.get = spy_get  # type: ignore[method-assign]
    cl.delete = spy_del  # type: ignore[method-assign]
    td = m.teardown(cl, ledger, n, m.RunState(), timeout_s=60.0, clock=clock2, sleep=clock2.sleep, budget_s=budget)
    expect(clock2.t <= deadline + 1e-6, f"teardown overshot budget {budget}s: elapsed={clock2.t - start2}s")
    expect(calls_after_deadline == [], f"API calls occurred after deadline: {calls_after_deadline}")
    expect(all(ts is not None and 0 < ts <= budget for _, _, ts in cl.timeouts_seen), f"bad timeout_s: {cl.timeouts_seen}")
    expect(td["deadline_expired"] is True and td["clean"] is False, f"must be marked unclean: {td}")
    expect(any("deadline expired" in item for item in td["leaked"]), f"unresolved items must be in leaked: {td['leaked']}")


def sc_r2_p1_12_kubeconfig_without_host_mounts_never_counts(m: Any) -> None:
    """--kubeconfig mode without node-side host mount verification never earns gate credit."""
    report, cl = run_scenario(m, with_host_mounts=False)
    expect(report["passed"] is True, f"cluster checks should pass: {report.get('error')}")
    expect(report["node_unpublish_verified"] is False, f"node_unpublish_verified must be False: {report}")
    expect(report["counts_for_gate"] is False, "run lacking host mount verification must NOT count for gate")
    expect(report["criteria"]["writer_payload"]["unpublished"]["host_mounts_gone"] is False, "writer host_mounts_gone")
    expect(report["criteria"]["reader_payload"]["unpublished"]["host_mounts_gone"] is False, "reader host_mounts_gone")
    expect(cl.token_objects() == [], "cleanup still succeeds")


def sc_r2_p1_13_lease_slow_creep(m: Any) -> None:
    """Lease whose renewTime creeps by 0.2s every 2s (ending 54s behind) is rejected."""
    report, _ = run_scenario(m, lease_creep_rate=0.1)
    crit = report["criteria"]["leader_election_stable"]
    expect(crit["ok"] is False, f"creeping lease must fail: {crit}")
    expect(any("lagged" in e for e in crit.get("errors", [])), f"expected lag error: {crit}")
    expect(report["passed"] is False and report["counts_for_gate"] is False, "must fail and not count")


def sc_r2_p1_14_filer_sentinel_continuity(m: Any) -> None:
    """Replacement empty filer Pod (or tampered sentinel) defeats forged 404s at reclaim."""
    report, _ = run_scenario(m, filer_reset_on_reclaim=True)
    expect(report["criteria"]["pv_reclaimed"]["ok"] is False, "replacement empty filer Pod must fail reclaim")
    expect("filer does not serve" in (report.get("error") or ""), f"{report.get('error')}")
    expect(report["passed"] is False and report["counts_for_gate"] is False, "must fail and not count")

    report2, _ = run_scenario(m, filer_corrupt_sentinel=True)
    expect(report2["criteria"]["pv_reclaimed"]["ok"] is False, "corrupted sentinel must fail reclaim")
    expect("SHA-256 mismatch" in (report2.get("error") or ""), f"{report2.get('error')}")


# ---------------------------------------------------------------------------
# Astra R3 P1-1..P1-8 tests
# ---------------------------------------------------------------------------


def sc_r3_p1_1_payload_lost_before_reclaim(m: Any) -> None:
    """Payload erased at reader unpublish (driver cleanup off or on) can never pass reclaim."""
    for retain in (True, False):
        report, cl = run_scenario(m, erase_on_reader_delete=True, filer_retain=retain)
        expect(report["criteria"]["pv_reclaimed"]["ok"] is False, f"premature data loss must fail reclaim (retain={retain})")
        expect("payload lost before PVC delete" in (report.get("error") or ""), f"{report.get('error')}")
        expect(report["passed"] is False and report["counts_for_gate"] is False, "must fail and not count")
        expect(report["criteria"]["teardown_clean"]["ok"] is True and cl.token_objects() == [], "teardown still runs")
    report, _ = run_scenario(m)
    pre = report["criteria"]["pv_reclaimed"]["backing_deleted"]["payload_before"]
    expect(pre["sha256"] == report["payload"]["sha256"] and pre["size"] == report["payload"]["size"], f"{pre}")


def k_r3_p1_2_list_envelope(m: Any) -> None:
    """Only a well-formed list envelope is evidence; malformed bodies never read as empty."""
    for body in ({}, None, [], {"items": None}, {"items": {}}, {"items": [1]}, {"items": [{}]}, {"items": [{"metadata": None}]}):
        expect_raises(m, lambda b=body: m.list_envelope(b, "X"), "malformed X list response")
    expect(m.list_envelope({"items": []}, "X") == [], "a real empty list is empty")
    item = {"metadata": {"name": "a"}}
    expect(m.list_envelope({"items": [item]}, "X") == [item], "valid items returned")


def sc_r3_p1_2_preflight_malformed_lists(m: Any) -> None:
    """HTTP 200 `{}` for CSINode / VolumeAttachment lists never permits installing the driver."""
    for path in ("/apis/storage.k8s.io/v1/csinodes", "/apis/storage.k8s.io/v1/volumeattachments"):
        clock = FakeClock()
        cl = FakeCluster(m, clock)
        cl.list_override[path] = {}
        report, _ = run_scenario(m, cl)
        expect("malformed" in (report.get("error") or ""), f"{path}: {report.get('error')}")
        expect(cl.creates == [], f"{path}: nothing may be created after a malformed list: {cl.creates}")
        expect(report["passed"] is False and report["counts_for_gate"] is False, "must fail")


def sc_r3_p1_2_teardown_malformed_lists(m: Any) -> None:
    """HTTP 200 `{}` during teardown never certifies VolumeAttachment / CSINode cleanup."""
    for path, key in (
        ("/apis/storage.k8s.io/v1/volumeattachments", "volume_attachments_gone"),
        ("/apis/storage.k8s.io/v1/csinodes", "csinode_unregistered"),
    ):
        clock = FakeClock()
        cl = FakeCluster(m, clock)

        def malform(c: FakeCluster, p: str = path) -> None:
            c.list_override[p] = {}

        cl.delete_hooks["Namespace"] = malform
        report, _ = run_scenario(m, cl)
        td = report["teardown"]
        expect(td.get(key) is False and td["clean"] is False, f"{path}: malformed list must not prove cleanup: {td}")
        expect(report["criteria"]["teardown_clean"]["ok"] is False and report["passed"] is False, "teardown unclean")


def _proc_gone(pid: int, wait_s: float = 3.0) -> bool:
    deadline = time.monotonic() + wait_s
    while True:
        try:
            raw = pathlib.Path(f"/proc/{pid}/stat").read_bytes()
        except (FileNotFoundError, ProcessLookupError):
            return True
        if raw[raw.rfind(b")") + 2 :].split()[:1] in ([b"Z"], [b"X"]):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)


def _wait_pid(path: pathlib.Path, wait_s: float = 5.0) -> int:
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        with contextlib.suppress(OSError, ValueError):
            return int(path.read_text(encoding="ascii").strip())
        time.sleep(0.01)
    raise AssertionError(f"helper never wrote {path}")


def _fake_kubectl(d: str, *, finish: bool) -> tuple[str, pathlib.Path]:
    """A kubectl stand-in that spawns a TERM-ignoring credential helper in its group."""
    pidfile = pathlib.Path(d, "helper.pid")
    tail = 'echo "{}"; exit 0' if finish else "exec sleep 300"
    script = pathlib.Path(d, "kubectl")
    script.write_text(
        "#!/bin/sh\n"
        f'echo $$ > "{d}/kubectl.pid"\n'
        f"sh -c 'trap \"\" TERM; echo $$ > \"{pidfile}.tmp\"; mv \"{pidfile}.tmp\" \"{pidfile}\"; exec sleep 300' "
        ">/dev/null 2>&1 </dev/null &\n"
        f'while [ ! -s "{pidfile}" ]; do sleep 0.01; done\n'
        f"{tail}\n",
        encoding="utf-8",
    )
    script.chmod(0o700)
    return str(script), pidfile


def _kill_leftover(pidfile: pathlib.Path) -> None:
    """Never leak a helper or fake kubectl (a mutant may not drain them): SIGKILL by pid."""
    for pf in (pidfile, pidfile.with_name("kubectl.pid")):
        with contextlib.suppress(OSError, ValueError):
            pid = int(pf.read_text(encoding="ascii").strip())
            if pathlib.Path(f"/proc/{pid}/cmdline").read_bytes() == b"sleep\x00300\x00":  # still ours
                os.kill(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            pf.unlink()


def k_r3_p1_3_kubectl_process_group(m: Any) -> None:
    """Kubeconfig mode: timeout, cancellation and normal exit all leave no group member alive."""
    with tempfile.TemporaryDirectory(prefix="rk-pg-") as d, mock.patch.object(
        m, "PGROUP_TERM_GRACE_S", 0.3
    ), mock.patch.object(m, "PGROUP_KILL_GRACE_S", 3.0):
        kubectl, pidfile = _fake_kubectl(d, finish=False)
        api = m.KubectlApi(kubectl, "/nonexistent/kc")
        try:
            # 1. timeout: helper ignores SIGTERM, so the group must be SIGKILLed.
            try:
                api.get("/version", timeout_s=1.0)
            except subprocess.TimeoutExpired:
                pass
            else:
                raise AssertionError("kubectl timeout must raise TimeoutExpired")
            helper = _wait_pid(pidfile)
            expect(_proc_gone(helper), f"credential helper {helper} survived a kubectl timeout")
        finally:
            _kill_leftover(pidfile)

        # 2. cancellation (SIGTERM to us while kubectl runs).
        guard = m.SignalGuard()
        try:
            with mock.patch.object(m, "SIGNALS", guard):
                guard.install()
                timer = threading.Timer(0.5, lambda: os.kill(os.getpid(), signal.SIGTERM))
                timer.start()
                try:
                    api.get("/version", timeout_s=3.0)
                except m.Cancelled:
                    pass
                else:
                    raise AssertionError("SIGTERM during kubectl must raise Cancelled")
                finally:
                    timer.cancel()
                    guard.restore()
            helper = _wait_pid(pidfile)
            expect(_proc_gone(helper), f"credential helper {helper} survived cancellation")
        finally:
            _kill_leftover(pidfile)

        # 3. normal exit with a helper left behind in the group.
        kubectl, pidfile = _fake_kubectl(d, finish=True)
        try:
            code, body = m.KubectlApi(kubectl, "/nonexistent/kc").get("/version", timeout_s=10.0)
            expect(code == 200 and body == {}, f"{code} {body}")
            helper = _wait_pid(pidfile)
            expect(_proc_gone(helper), f"credential helper {helper} outlived a successful kubectl")
        finally:
            _kill_leftover(pidfile)


def k_r3_p1_3_node_local_group_drain(m: Any) -> None:
    """Node-local mode: the server's whole group is signalled and drained (verified) before files go."""
    with tempfile.TemporaryDirectory(prefix="rk-pgn-") as d:
        pidfile = pathlib.Path(d, "child.pid")
        server = subprocess.Popen(
            [
                "sh",
                "-c",
                f"sh -c 'trap \"\" TERM; echo $$ > \"{pidfile}.tmp\"; mv \"{pidfile}.tmp\" \"{pidfile}\"; exec sleep 300' "
                ">/dev/null 2>&1 </dev/null & exec sleep 300",
            ],
            start_new_session=True,
        )
        try:
            child = _wait_pid(pidfile)
            ops = m.NodeOps(term_timeout_s=3.0, kill_timeout_s=3.0, drain_timeout_s=5.0)
            out = m.node_local_cleanup(server, None, None, False, ops)
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(server.pid, signal.SIGKILL)
            server.wait()
            _kill_leftover(pidfile)
        expect(out["server"]["exit_code"] == -signal.SIGTERM, f"server must get SIGTERM via its group: {out['server']}")
        expect(child in out["descendants_left"], f"TERM-ignoring group member must be found: {out}")
        expect(out["descendants_drained"] is True and _proc_gone(child), f"group member must be drained: {out}")
        expect(any("survived shutdown" in p for p in out["problems"]), f"{out['problems']}")


def sc_r3_p1_3_undrained_keeps_files(m: Any) -> None:
    """An unkillable descendant: no cgroup rmdir and no run-dir removal; verdict FAIL."""
    report, node, _ = run_node_local_scenario(m, descendant=True, unkillable=True)
    cln = report["node_local_cleanup"]
    expect(cln["descendants_drained"] is False and cln["descendants_alive"] == [5555], f"{cln}")
    expect(any("refusing filesystem cleanup" in p for p in cln["problems"]), f"{cln['problems']}")
    expect(len(report["_test"]["work_left"]) == 1, f"run dir must stay while processes live: {report['_test']}")
    expect(len(report["_test_cgroups_left"]) == 1, f"cgroup must stay while processes live: {report['_test_cgroups_left']}")
    expect(node.killpgs and node.killpgs[0] == (4242, signal.SIGTERM), f"server group SIGTERMed first: {node.killpgs}")
    expect((4242, signal.SIGKILL) in node.killpgs, f"group SIGKILL escalation: {node.killpgs}")
    expect(report["verdict"] == "FAIL" and report["counts_for_gate"] is False, "must fail")


def k_r3_p1_4_ledger_transfer(m: Any) -> None:
    """A signal (or error) during ledger.record never loses the cleanup record."""
    n = names_for(m)

    def created(kind: str) -> dict[str, Any]:
        obj = m.build_namespace(n) if kind == "Namespace" else m.build_csidriver(n)
        obj = copy.deepcopy(obj)
        obj["metadata"]["uid"] = f"uid-{kind}"
        return obj

    real_entry = m.LedgerEntry
    for where in ("entry", "clear"):
        guard = m.SignalGuard()
        ledger = m.OwnershipLedger(TOKEN)
        obj = created("Namespace")
        path = ledger.mark_pending(obj)[2]
        real_clear = ledger.clear_pending

        def fire_entry(**kw: Any) -> Any:
            guard.handle(signal.SIGTERM)
            return real_entry(**kw)

        def fire_clear(p: str) -> None:
            guard.handle(signal.SIGTERM)
            real_clear(p)

        patches = [mock.patch.object(m, "SIGNALS", guard)]
        if where == "entry":
            patches.append(mock.patch.object(m, "LedgerEntry", fire_entry))
        else:
            ledger.clear_pending = fire_clear  # type: ignore[method-assign]
        with contextlib.ExitStack() as stack:
            for pt in patches:
                stack.enter_context(pt)
            try:
                ledger.record(obj)
            except m.Cancelled:
                pass
            else:
                raise AssertionError(f"{where}: the held signal must be raised after the transfer")
        expect([e.path for e in ledger.entries] == [path], f"{where}: confirmed entry must be recorded: {ledger.entries}")
        expect(ledger.pending == [], f"{where}: pending cleared only after recording: {ledger.pending}")

    # A non-signal failure mid-transfer keeps the pending intent (reconcilable).
    ledger = m.OwnershipLedger(TOKEN)
    obj = created("CSIDriver")
    item = ledger.mark_pending(obj)

    def boom(**_kw: Any) -> Any:
        raise RuntimeError("boom")

    with mock.patch.object(m, "LedgerEntry", boom):
        try:
            ledger.record(obj)
        except RuntimeError:
            pass
    expect(item in ledger.pending, f"pending intent must survive a failed record: {ledger.pending}")


def sc_r3_p1_4_signal_during_node_ownership(m: Any) -> None:
    """SIGTERM right after mkdir / spawn: the handle is still registered and cleaned up."""
    report, node, _ = run_node_local_scenario(m, signal_at="run_dir_mkdir")
    cln = report["node_local_cleanup"]
    expect(report["cancelled"] == ["SIGTERM"] and "Cancelled" in (report.get("error") or ""), f"{report.get('error')}")
    expect(cln["run_dir"]["created"] is True and cln["run_dir"]["removed"] is True, f"{cln['run_dir']}")
    expect(report["_test"]["work_left"] == [] and node.procs == [], f"{report['_test']} {node.procs}")

    report, node, _ = run_node_local_scenario(m, signal_at="cgroup_mkdir")
    cln = report["node_local_cleanup"]
    expect("Cancelled" in (report.get("error") or ""), f"{report.get('error')}")
    expect(cln["cgroup"]["created"] is True and cln["cgroup"]["removed"] is True, f"{cln['cgroup']}")
    expect(report["_test_cgroups_left"] == [] and report["_test"]["work_left"] == [] and node.procs == [], "nothing left")

    report, node, _ = run_node_local_scenario(m, signal_at="popen")
    cln = report["node_local_cleanup"]
    expect("Cancelled" in (report.get("error") or ""), f"{report.get('error')}")
    expect(len(node.procs) == 1 and node.procs[0].signals == [signal.SIGTERM], f"spawned server must be stopped: {node.procs}")
    expect(cln["clean"] is True and report["_test"]["work_left"] == [], f"{cln}")
    expect(report["verdict"] == "FAIL", "cancelled run fails")


def k_r3_p1_5_rmtree_confined(m: Any) -> None:
    """Removal goes strictly through the pinned fd; a replacement at rd.name is never touched."""
    with tempfile.TemporaryDirectory(prefix="rk-rm-") as anchor:
        os.chmod(anchor, 0o700)
        base = f"{anchor}/base"
        base_fd = m.open_trusted_dir(base, anchor=anchor, create_leaf=True, euid=os.geteuid())
        try:
            rd = m.acquire_run_dir(base, base_fd)
            outside = pathlib.Path(anchor, "outside")
            outside.mkdir()
            (outside / "keep").write_text("k", encoding="utf-8")
            pathlib.Path(rd.path, "sub", "deeper").mkdir(parents=True)
            pathlib.Path(rd.path, "sub", "deeper", "f").write_text("x", encoding="utf-8")
            pathlib.Path(rd.path, "top").write_text("y", encoding="utf-8")
            os.symlink(outside, f"{rd.path}/link")
            # Race after intact(): the original moves away, a replacement takes rd.name.
            os.rename(rd.path, f"{base}/moved")
            os.mkdir(rd.path, 0o700)
            pathlib.Path(rd.path, "victim").write_text("v", encoding="utf-8")
            rd.intact = lambda: True  # type: ignore[method-assign]
            res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)
            expect(res["removed"] is False and "replaced" in (res["error"] or ""), f"{res}")
            expect(pathlib.Path(rd.path, "victim").read_text(encoding="utf-8") == "v", "replacement must stay untouched")
            expect(os.listdir(f"{base}/moved") == [], "pinned original emptied through its fd")
            expect((outside / "keep").exists(), "symlink target never followed")
            # An EMPTY replacement must not be unlinked either.
            os.rename(rd.path, f"{base}/victim-dir")
            os.mkdir(rd.path, 0o700)
            res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)
            expect(res["removed"] is False and os.path.isdir(rd.path), f"empty replacement must survive: {res}")
            rd.close_dir()
        finally:
            os.close(base_fd)


def k_r3_p1_6_publish_atomic(m: Any) -> None:
    """Exclusive temp + full write + fsync + os.replace; planted symlinks never followed; failures clean up."""
    with tempfile.TemporaryDirectory(prefix="rk-pub-") as d:
        victim = pathlib.Path(d, "victim")
        victim.write_text("victim", encoding="utf-8")
        dest = pathlib.Path(d, "report.json")
        os.symlink(victim, dest)
        m.publish_report(str(dest), b'{"verdict": "PASS"}\n')
        expect(victim.read_text(encoding="utf-8") == "victim", "planted dest symlink target must be untouched")
        expect(not dest.is_symlink() and dest.read_bytes() == b'{"verdict": "PASS"}\n', "dest replaced atomically")
        # A planted symlink at the first temp name is never opened through.
        planted = pathlib.Path(d, f".report.json.{'aa' * 8}.tmp")
        os.symlink(victim, planted)
        with mock.patch.object(m.secrets, "token_hex", side_effect=["aa" * 8, "bb" * 8]):
            m.publish_report(str(dest), b"second\n")
        expect(victim.read_text(encoding="utf-8") == "victim" and dest.read_bytes() == b"second\n", "temp symlink skipped")
        planted.unlink()
        # Short writes are completed.
        real_write = os.write
        with mock.patch.object(m.os, "write", lambda fd, b: real_write(fd, bytes(b[:3]))):
            m.publish_report(str(dest), b"0123456789" * 7)
        expect(dest.read_bytes() == b"0123456789" * 7, "full-write loop")
        # Write / fsync failures leave no temp file and the old report intact.
        before = sorted(os.listdir(d))
        for target in ("write", "fsync"):
            def fail(*_a: Any, _t: str = target) -> Any:
                raise OSError(errno.ENOSPC, f"injected {_t} failure")

            with mock.patch.object(m.os, target, fail):
                try:
                    m.publish_report(str(dest), b"never")
                except OSError:
                    pass
                else:
                    raise AssertionError(f"{target} failure must raise")
            expect(sorted(os.listdir(d)) == before, f"{target}: temp file must be removed: {os.listdir(d)}")
            expect(dest.read_bytes() == b"0123456789" * 7, f"{target}: old report untouched")


def _passing_report(m: Any) -> dict[str, Any]:
    return {
        "gate": m.GATE,
        "criteria": {c: {"ok": True} for c in m.CRITERIA},
        "identity": {"target": "rustkube", "counts_for_gate": True, "allow_control": False},
    }


def k_r3_p1_7_main_finalization_signals(m: Any) -> None:
    """In-process: a signal during finalization fails BOTH the published report and the exit
    status; one after the verdict is fixed changes neither."""
    for when in ("during", "after", "none"):
        with tempfile.TemporaryDirectory(prefix="rk-main-") as d:
            out = pathlib.Path(d, "report.json")
            victim = pathlib.Path(d, "victim")
            victim.write_text("victim", encoding="utf-8")
            os.symlink(victim, out)
            guard = m.SignalGuard()
            real_fin = m.finalize_report
            calls = {"fin": 0}

            def fin(r: dict[str, Any]) -> dict[str, Any]:
                calls["fin"] += 1
                if when == "during" and calls["fin"] == 1:
                    guard.handle(signal.SIGTERM)
                return real_fin(r)

            def emit(t: str) -> bool:
                if when == "after":
                    guard.handle(signal.SIGTERM)  # the report is already committed
                stdout.append(t)
                return True

            stdout: list[str] = []
            with mock.patch.object(m, "SIGNALS", guard), mock.patch.object(
                m, "run_gate", lambda *_a, **_k: _passing_report(m)
            ), mock.patch.object(m, "finalize_report", fin), mock.patch.object(
                m, "emit_stdout", emit
            ), mock.patch.object(m, "log", lambda _msg: None):
                rc = m.main(["--kubeconfig", "/nonexistent/kc", "--report-out", str(out)])
            published = json.loads(out.read_text(encoding="utf-8"))
            expect(victim.read_text(encoding="utf-8") == "victim", f"{when}: report symlink target untouched")
            expect(rc == published["exit_code"] and (rc == 0) == (published["verdict"] == "PASS"), f"{when}: rc {rc} vs published {published['verdict']}")
            expect(json.loads(stdout[0])["verdict"] == published["verdict"], f"{when}: stdout and file agree")
            want = "FAIL" if when == "during" else "PASS"
            expect(published["verdict"] == want, f"{when}: want {want}, got {published['verdict']} {published['verdict_reasons']}")


_CLI_DRIVER = r'''
import os, signal, sys
sys.path.insert(0, sys.argv[1])
import test_seaweedfs_csi as m
mode, out = sys.argv[2], sys.argv[3]
m.run_gate = lambda *a, **k: {
    "gate": m.GATE,
    "criteria": {c: {"ok": True} for c in m.CRITERIA},
    "identity": {"target": "rustkube", "counts_for_gate": True, "allow_control": False},
}
if mode == "term_during":
    real_fin, n = m.finalize_report, [0]
    def fin(r):
        n[0] += 1
        if n[0] == 1:
            os.kill(os.getpid(), signal.SIGTERM)
        return real_fin(r)
    m.finalize_report = fin
elif mode == "term_after":
    real_emit = m.emit_stdout
    def emit(text):
        os.kill(os.getpid(), signal.SIGTERM)  # the report is committed: absorbed
        ok = real_emit(text)
        os.kill(os.getpid(), signal.SIGINT)
        return ok
    m.emit_stdout = emit
elif mode == "term_held_before_check":
    real_collect, n = m.collect_held_signals, [0]
    def collect():
        n[0] += 1
        if n[0] == 1:
            os.kill(os.getpid(), signal.SIGTERM)  # held by the kernel; the pre-commit check must see it
        return real_collect()
    m.collect_held_signals = collect
elif mode == "term_after_collect":
    real_collect, n = m.collect_held_signals, [0]
    def collect():
        real_collect()
        n[0] += 1
        if n[0] == 1:
            os.kill(os.getpid(), signal.SIGTERM)  # after sigtimedwait, before the cutoff's sigpending read
    m.collect_held_signals = collect
elif mode in ("term_after_cutoff", "term_inside_replace", "term_during_dir_fsync"):
    import stat
    real_replace, real_fsync, n = os.replace, os.fsync, [0]
    def rep(*a, **k):
        if mode == "term_after_cutoff" and n[0] == 0:
            n[0] += 1
            os.kill(os.getpid(), signal.SIGTERM)  # after the cutoff, the rename syscall still ahead: committed section
        res = real_replace(*a, **k)
        if mode == "term_inside_replace" and n[0] == 0:
            n[0] += 1
            os.kill(os.getpid(), signal.SIGTERM)  # the rename has happened, os.replace still returning
        return res
    def fsync(fd):
        if mode == "term_during_dir_fsync" and n[0] == 0 and stat.S_ISDIR(os.fstat(fd).st_mode):
            n[0] += 1
            os.kill(os.getpid(), signal.SIGTERM)  # committed: absorbed, never republished
        return real_fsync(fd)
    m.os.replace = rep
    m.os.fsync = fsync
elif mode in ("dir_fsync_eio", "dir_fsync_eio_stat_eacces"):
    import errno, stat
    real_fsync, real_stat, n = os.fsync, os.stat, [0]
    def fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode) and n[0] == 0:
            n[0] += 1
            raise OSError(errno.EIO, "injected dir fsync failure")
        return real_fsync(fd)
    def stat_(path, *a, dir_fd=None, **k):
        if mode == "dir_fsync_eio_stat_eacces" and n[0] and dir_fd is not None and os.path.basename(str(path)) == os.path.basename(out):
            raise PermissionError(errno.EACCES, "injected identity-check failure")
        return real_stat(path, *a, dir_fd=dir_fd, **k)
    m.os.fsync = fsync
    m.os.stat = stat_
rc = m.main(["--kubeconfig", "/nonexistent/kc", "--report-out", out], restore_signals=False)
os.kill(os.getpid(), signal.SIGTERM)  # after main returned: still never changes the exit status
raise SystemExit(rc)
'''


def _harness_dir(m: Any, d: str) -> str:
    """The harness under test (mutant source included) + its versions.json, importable by a child."""
    hd = pathlib.Path(d, "harness")
    hd.mkdir()
    (hd / "test_seaweedfs_csi.py").write_text(getattr(m, "__rk_source__", None) or HARNESS.read_text(encoding="utf-8"), encoding="utf-8")
    (hd / "versions.json").write_bytes((TOOLS_DIR / "versions.json").read_bytes())
    return str(hd)


def k_r3_p1_7_cli_exit_matches_published(m: Any) -> None:
    """Real CLI process: SIGTERM during/after finalization and a closed stdout pipe never make
    the exit status disagree with the published verdict."""
    with tempfile.TemporaryDirectory(prefix="rk-cli-") as d:
        hd = _harness_dir(m, d)
        driver = pathlib.Path(d, "driver.py")
        driver.write_text(_CLI_DRIVER, encoding="utf-8")
        py = [sys.executable, *(["-O"] * sys.flags.optimize), "-B", str(driver), hd]
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        # R6 P1-3: the cutoff is the last sigpending() read right before os.replace. Before it
        # (held by the kernel, before or after the sigtimedwait collection): FAIL + 128+signum.
        # After it (the rename syscall still ahead, the rename done, the dir fsync): PASS + 0.
        for mode, want, want_rc in (
            ("term_during", "FAIL", 128 + signal.SIGTERM),
            ("term_after", "PASS", 0),
            ("term_held_before_check", "FAIL", 128 + signal.SIGTERM),
            ("term_after_collect", "FAIL", 128 + signal.SIGTERM),
            ("term_after_cutoff", "PASS", 0),
            ("term_inside_replace", "PASS", 0),
            ("term_during_dir_fsync", "PASS", 0),
            ("dir_fsync_eio", "FAIL", 1),
            ("dir_fsync_eio_stat_eacces", "FAIL", 1),
            ("pipe", "PASS", 0),
        ):
            out = pathlib.Path(d, f"{mode}.json")
            if mode == "pipe":
                r, w = os.pipe()
                os.close(r)  # every stdout write hits EPIPE
                try:
                    proc = subprocess.run([*py, mode, str(out)], stdout=w, stderr=subprocess.PIPE, env=env, timeout=60, check=False)
                finally:
                    os.close(w)
            else:
                proc = subprocess.run([*py, mode, str(out)], capture_output=True, env=env, timeout=60, check=False)
            published = json.loads(out.read_text(encoding="utf-8"))
            err = proc.stderr.decode(errors="replace")[-1500:]
            if mode == "dir_fsync_eio_stat_eacces":
                # R6 P1-1: the committed file's identity cannot be verified, so it is left untouched
                # -- but finalization completes: FAIL + the recovery record on stdout, exit 1.
                got = json.loads(proc.stdout)
                rec = got.get("publication_recovery") or {}
                expect(published["verdict"] == "PASS", f"{mode}: an unverifiable file is never touched")
                expect(got["verdict"] == "FAIL" and got["exit_code"] == proc.returncode == 1, f"{mode}: rc {proc.returncode} {got['verdict']}; {err}")
                expect(rec.get("committed") is True and rec.get("retracted") is False and "PermissionError" in (rec.get("error") or ""), f"{mode}: {rec}")
                expect("Traceback" not in err and "recovery" in err, f"{mode}: stderr must carry the recovery: {err}")
                continue
            expect(published["verdict"] == want, f"{mode}: published {published['verdict']} want {want}; {err}")
            expect(proc.returncode == want_rc == published["exit_code"], f"{mode}: exit {proc.returncode} vs published {want}/{published['exit_code']}; {err}")
            expect("Traceback" not in err and "Exception ignored" not in err, f"{mode}: {err}")
            if mode in ("term_during", "term_held_before_check", "term_after_collect"):
                expect(published["cancelled"] == ["SIGTERM"], f"{mode}: {published['cancelled']}")
            if mode != "pipe":
                expect(json.loads(proc.stdout)["verdict"] == want, f"{mode}: stdout verdict")
            leftovers = [p for p in os.listdir(d) if p.endswith(".tmp")]
            expect(leftovers == [], f"{mode}: temp files left: {leftovers}")


# Generic homelab-leak patterns: no real machine name is embedded here.
_HOST_PATTERNS = (
    # appliance-style host names: <word>-pc-<n>, nuc-<n>, <word>-node-<n> ...
    re.compile(r"(?i)\b[a-z][a-z0-9]*[-_](?:pc|nuc|box|srv|server|host)[-_]?\d+\b"),
    re.compile(r"(?i)\b(?:mini|micro|nuc)[-_]?(?:pc|node|box)?[-_]?\d+\b"),
    # private / non-RFC 2606 DNS suffixes (RFC 2606 / 6761: example, test, invalid, localhost).
    re.compile(r"(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:local|lan|home|internal|localdomain|corp|intranet|home\.arpa|ts\.net|tailscale\.net)\b"),
    # mesh-VPN network names (word assembled at runtime so this file never contains it).
    re.compile(r"(?i)\b" + "tail" + r"net\b|\btail[0-9a-f]{4,}\b"),
)
_TOKENS = tuple("".join(parts) for parts in (("pass", "word"), ("bear", "er "), ("BEGIN ", "PRIVATE"), ("rk-", "corpus"), ("Backups/", "k3s"), ("ssh-", "host")))
_ALLOWED_NETS = (
    "127.0.0.0/8", "0.0.0.0/32", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.244.0.0/16", "10.96.0.0/12",
    # IPv6: loopback, unspecified, RFC 3849 + RFC 9637 documentation prefixes.
    "::1/128", "::/128", "2001:db8::/32", "3fff::/20",
)
_IPV4_RE = re.compile(r"(?<![0-9A-Za-z.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9A-Za-z]|\.\d)")
# Any run of hex digits / colons (/ dots for an embedded IPv4) with at least two colons; validated below.
# R5 P2: a trailing `.` that is not followed by a digit (sentence punctuation) ends the literal.
_IPV6_RE = re.compile(r"(?<![0-9A-Za-z:.])((?:[0-9A-Fa-f]{0,4}:){2,7}(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{1,4})?)(?![0-9A-Za-z:]|\.\d)")


def _ip_leaks(text: str) -> list[str]:
    """Every IPv4 / IPv6 literal outside the allowed networks. IPv4 octets with
    leading zeros (inet_aton would read them) are normalized, never skipped;
    IPv4-mapped IPv6 is judged by its IPv4."""
    import ipaddress

    allowed = [ipaddress.ip_network(n) for n in _ALLOWED_NETS]

    def bad(ip: Any) -> bool:
        mapped = getattr(ip, "ipv4_mapped", None)
        ip = mapped or ip
        return not any(ip.version == n.version and ip in n for n in allowed)

    found = set()
    for lit in _IPV4_RE.findall(text):
        octets = [int(o) for o in lit.split(".")]
        if all(o <= 255 for o in octets) and bad(ipaddress.IPv4Address(".".join(map(str, octets)))):
            found.add(f"ip:{lit}")
    for lit in _IPV6_RE.findall(text):
        if sum(c.isalnum() for c in lit) < 3:
            continue  # `[::2]`-style slices, `a::b`: never an address worth leaking
        try:
            ip = ipaddress.IPv6Address(lit)
        except ValueError:
            continue
        if bad(ip):
            found.add(f"ip:{lit}")
    return sorted(found)


def scan_for_homelab_leaks(text: str) -> list[str]:
    """Every IPv4 / IPv6 literal outside loopback / unspecified / documentation ranges (RFC 5737,
    RFC 3849, RFC 9637) and the synthetic pod + service CIDRs, every appliance-style or
    private-suffix host name, the local machine's own hostname, and known secret / backup
    markers."""
    found: list[str] = list(_ip_leaks(text))
    for pat in _HOST_PATTERNS:
        found.extend(f"host:{h}" for h in sorted(set(pat.findall(text))))
    me = socket.gethostname().split(".")[0]
    if me and me.lower() != "localhost" and len(me) >= 4 and re.search(rf"(?i)\b{re.escape(me)}\b", text):
        found.append("host:<this machine's hostname>")
    found.extend(f"token:{t}" for t in _TOKENS if t.lower() in text.lower())
    return sorted(found)


def tool_text_files(root: pathlib.Path) -> list[pathlib.Path]:
    """Every file under `root`, recursively (bytecode caches excluded): all of them must be
    UTF-8 text the scanner can read -- a binary blob could hide anything."""
    return sorted(
        p for p in root.rglob("*")
        if p.is_file() and "__pycache__" not in p.relative_to(root).parts and p.suffix not in (".pyc", ".pyo")
    )


def scan_tree(root: pathlib.Path) -> dict[str, list[str]]:
    """relative path -> leaks, for every file `tool_text_files` returns (undecodable = a leak)."""
    out: dict[str, list[str]] = {}
    for path in tool_text_files(root):
        rel = str(path.relative_to(root))
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            out[rel] = ["binary:not UTF-8 text"]
            continue
        hits = scan_for_homelab_leaks(text)
        if hits:
            out[rel] = hits
    return out


def k_r3_p1_8_leak_scanner_self_test(m: Any) -> None:
    """The scanner flags synthesized leaks (built at runtime, never stored as literals)."""
    del m
    host = "-".join(("mini", "pc", "07"))
    lan = ".".join(("printer", "lan"))
    ip = ".".join(("192", "168", "1", "20"))
    cgnat = ".".join(("100", "64", "3", "9"))
    ula = ":".join(("fd12", "3456", "789a", "", "1"))
    link_local = ":".join(("fe80", "", "1"))
    global6 = ":".join(("2a00", "1450", "4001", "", "200e"))
    mapped = "::ffff:" + ".".join(("10", "1", "2", "3"))
    padded = ".".join(("192", "168", "001", "020"))
    hits = scan_for_homelab_leaks(
        f"ssh {host}; curl http://{lan}/; {ip}; {cgnat}; [{ula}]:6443; {link_local}%eth0; {global6}/64 {mapped} {padded}. {ip}."
    )
    for want in (f"host:{host}", f"host:{lan}", f"ip:{ip}", f"ip:{cgnat}", f"ip:{ula}", f"ip:{link_local}", f"ip:{global6}", f"ip:{mapped}", f"ip:{padded}"):
        expect(want in hits, f"scanner missed {want}: {hits}")
    # R5 P2: a literal followed by sentence punctuation is still a literal.
    for tail in (".", ",", ";", ")", ".\n", ". Next"):
        text = f"address {link_local}{tail}"
        expect(f"ip:{link_local}" in scan_for_homelab_leaks(text), f"scanner missed {text!r}: {scan_for_homelab_leaks(text)}")
    text = "address " + ":".join(("fe80", "", "1")) + "."
    expect(scan_for_homelab_leaks(text) == ["ip:" + ":".join(("fe80", "", "1"))], f"{text!r}: {scan_for_homelab_leaks(text)}")
    allowed = "10.244.0.1 127.0.0.1 192.0.2.10 10.96.0.4 node-a example.com ::1 [::]:80 2001:db8::5 xs[::2] 12:34:56 sha256:abcd ::1. 2001:db8::5."
    expect(scan_for_homelab_leaks(allowed) == [], f"allowed literals: {scan_for_homelab_leaks(allowed)}")
    # The tree walk is recursive and covers every text file type.
    with tempfile.TemporaryDirectory(prefix="rk-scan-") as d:
        root = pathlib.Path(d)
        (root / "deploy" / "nested").mkdir(parents=True)
        (root / "deploy" / "nested" / "values.yaml").write_text(f"host: {ula}\n", encoding="utf-8")
        (root / "notes.txt").write_text(f"{ip}\n", encoding="utf-8")
        (root / "blob.bin").write_bytes(b"\xff\xfe\x00")
        (root / "__pycache__").mkdir()
        (root / "__pycache__" / "x.cpython.pyc").write_bytes(b"\xff")
        found = scan_tree(root)
        expect(sorted(found) == ["blob.bin", "deploy/nested/values.yaml", "notes.txt"], f"recursive walk: {found}")
    expect(scan_for_homelab_leaks(socket.gethostname()) != [] or len(socket.gethostname()) < 4, "own hostname flagged")


# --- Astra R4 P1-1 .. P1-9 ------------------------------------------------------


def _leader_unreaped(pid: int) -> bool:
    """True while `pid` still has a /proc entry (running, or an unreaped zombie)."""
    return os.path.exists(f"/proc/{pid}")


def k_r4_p1_1_kubectl_leader_unreaped(m: Any) -> None:
    """Kubeconfig mode: every group signal is sent while the kubectl leader is still unreaped
    (its pgid cannot be recycled); the leader is reaped exactly once, last; a leader reaped by
    someone else is never followed by a group signal."""
    real_killpg = os.killpg
    with tempfile.TemporaryDirectory(prefix="rk-r4pg-") as d, mock.patch.object(
        m, "PGROUP_TERM_GRACE_S", 0.3
    ), mock.patch.object(m, "PGROUP_KILL_GRACE_S", 3.0):
        sent: list[tuple[int, int, bool]] = []

        def spy_killpg(pgid: int, sig: int) -> None:
            sent.append((pgid, int(sig), _leader_unreaped(pgid)))
            real_killpg(pgid, sig)

        # Normal exit with a TERM-ignoring helper left in the group.
        kubectl, pidfile = _fake_kubectl(d, finish=True)
        try:
            with mock.patch.object(m.os, "killpg", spy_killpg):
                code, body = m.KubectlApi(kubectl, "/nonexistent/kc").get("/version", timeout_s=10.0)
            leader = int(pathlib.Path(d, "kubectl.pid").read_text(encoding="ascii").strip())
            helper = _wait_pid(pidfile)
            expect(code == 200 and body == {}, f"{code} {body}")
            expect(sent and all(pg == leader and alive for pg, _s, alive in sent), f"group signalled after the leader was reaped: {sent}")
            freeze = (int(signal.SIGSTOP), int(signal.SIGCONT))
            expect([s_ for _p, s_, _a in sent if s_ not in freeze] == [int(signal.SIGTERM), int(signal.SIGKILL)], f"TERM then KILL: {sent}")
            stops = [s_ for _p, s_, _a in sent if s_ in freeze]
            expect(stops and stops == list(freeze) * (len(stops) // 2), f"every group check freezes, then continues: {sent}")
            expect(_proc_gone(helper) and not _leader_unreaped(leader), "helper drained, then the leader reaped")
        finally:
            _kill_leftover(pidfile)
            pathlib.Path(d, "kubectl.pid").unlink(missing_ok=True)

        # Timeout: the leader is still running when the group is signalled.
        sent.clear()
        kubectl, pidfile = _fake_kubectl(d, finish=False)
        try:
            with mock.patch.object(m.os, "killpg", spy_killpg):
                try:
                    m.KubectlApi(kubectl, "/nonexistent/kc").get("/version", timeout_s=1.0)
                except subprocess.TimeoutExpired:
                    pass
                else:
                    raise AssertionError("timeout must raise TimeoutExpired")
            leader = int(pathlib.Path(d, "kubectl.pid").read_text(encoding="ascii").strip())
            expect(sent and all(alive for _pg, _s, alive in sent), f"{sent}")
            expect(not _leader_unreaped(leader) and _proc_gone(_wait_pid(pidfile)), "leader reaped last, helper gone")
        finally:
            _kill_leftover(pidfile)
            pathlib.Path(d, "kubectl.pid").unlink(missing_ok=True)

        # Someone else reaps the leader: never signal its former group number.
        sent.clear()
        kubectl, pidfile = _fake_kubectl(d, finish=True)
        real_drain = m.drain_pipes_unreaped

        def drain_then_foreign_reap(proc: Any, data: Any, timeout: Any) -> Any:
            out = real_drain(proc, data, timeout)
            os.waitpid(proc.pid, 0)  # an outside waitpid(-1) reaps the leader
            return out

        try:
            with mock.patch.object(m.os, "killpg", spy_killpg), mock.patch.object(m, "drain_pipes_unreaped", drain_then_foreign_reap):
                expect_raises(m, lambda: m.KubectlApi(kubectl, "/nonexistent/kc").get("/version", timeout_s=10.0), "not confirmed gone")
            expect(sent == [], f"no group signal after the leader was reaped elsewhere: {sent}")
        finally:
            _kill_leftover(pidfile)
            pathlib.Path(d, "kubectl.pid").unlink(missing_ok=True)


def sc_r4_p1_1_node_local_leader_unreaped(m: Any) -> None:
    """Node-local: the server leader is reaped only after the descendant drain; once it has been
    reaped (by anyone) its number never identifies the session: a recycled session is untouched."""
    report, node, _ = run_node_local_scenario(m, descendant=True)
    ev = node.events
    expect("reap_leader" in ev and ev.count("reap_leader") == 1, f"leader reaped exactly once: {ev}")
    last_scan = max(i for i, e in enumerate(ev) if e == "proc_table" or e.startswith("killpg:"))
    expect(ev.index("reap_leader") > last_scan, f"leader reaped only after the last scan / group signal: {ev}")
    expect(report["node_local_cleanup"]["descendants_drained"] is True and node.killed == [5555], f"{report['node_local_cleanup']}")

    report, node, _ = run_node_local_scenario(m, leader_reaped_early=True)
    cln = report["node_local_cleanup"]
    expect(6666 not in node.killed, f"a recycled session id must never be signalled: {node.killed}")
    expect(6666 not in cln.get("descendants_left", []), f"{cln}")
    expect(not any(e == f"killpg:4242:{int(signal.SIGKILL)}" for e in node.events), f"no group SIGKILL by a reaped leader's number: {node.events}")
    expect(cln.get("leader_lost") is True and cln["clean"] is False, f"{cln}")
    expect(report["verdict"] == "FAIL", "unprovable ownership fails the run")


def k_r4_p1_2_kubectl_signal_after_drain(m: Any) -> None:
    """A SIGTERM right after the pipes drained, or during the group check, still drains the whole
    group and reaps the leader before `Cancelled` propagates."""
    with tempfile.TemporaryDirectory(prefix="rk-r4c-") as d, mock.patch.object(
        m, "PGROUP_TERM_GRACE_S", 0.3
    ), mock.patch.object(m, "PGROUP_KILL_GRACE_S", 3.0):
        for where in ("after_drain", "group_check"):
            guard = m.SignalGuard()
            kubectl, pidfile = _fake_kubectl(d, finish=True)
            real_drain, real_members = m.drain_pipes_unreaped, m.live_group_members
            fired = {"n": 0}

            def drain(proc: Any, data: Any, timeout: Any) -> Any:
                out = real_drain(proc, data, timeout)
                if where == "after_drain" and not fired["n"]:
                    fired["n"] += 1
                    guard.handle(signal.SIGTERM)
                return out

            def members(pgid: int, leader: int) -> list[int]:
                if where == "group_check" and not fired["n"]:
                    fired["n"] += 1
                    guard.handle(signal.SIGTERM)
                return real_members(pgid, leader)

            try:
                with mock.patch.object(m, "SIGNALS", guard), mock.patch.object(m, "drain_pipes_unreaped", drain), mock.patch.object(
                    m, "live_group_members", members
                ):
                    try:
                        m.KubectlApi(kubectl, "/nonexistent/kc").get("/version", timeout_s=10.0)
                    except m.Cancelled:
                        pass
                    else:
                        raise AssertionError(f"{where}: the signal must surface as Cancelled")
                leader = int(pathlib.Path(d, "kubectl.pid").read_text(encoding="ascii").strip())
                helper = _wait_pid(pidfile)
                expect(fired["n"] == 1 and guard.received == ["SIGTERM"], f"{where}: {guard.received}")
                expect(_proc_gone(helper), f"{where}: helper {helper} stranded by the signal")
                expect(not _leader_unreaped(leader), f"{where}: leader {leader} left unreaped")
            finally:
                _kill_leftover(pidfile)
                pathlib.Path(d, "kubectl.pid").unlink(missing_ok=True)


def _trace_line_events(code: Any, fire_at: int | None, fire: Callable[[], None]) -> tuple[Callable[..., Any], dict[str, int]]:
    """sys.settrace hook counting 'line' events of `code`'s frames only; fires at the n-th
    (recording that line number as `seen["line"]`)."""
    seen = {"n": 0, "line": 0, "pre_body": 0, "body_visits": 0}

    def local(frame: Any, event: str, _arg: Any) -> Any:
        if event == "line":
            seen["n"] += 1
            if frame.f_lineno == seen.get("body_line"):
                seen["body_visits"] += 1
            if fire_at is not None and seen["n"] == fire_at:
                seen["line"] = frame.f_lineno
                # Before the body ever started (its call line counts once: the `with`
                # exit may revisit it after the body returned).
                seen["pre_body"] = int(seen["body_visits"] == 0 or (seen["body_visits"] == 1 and frame.f_lineno == seen.get("body_line")))
                fire()
        return local

    def tracer(frame: Any, event: str, _arg: Any) -> Any:
        return local if event == "call" and frame.f_code is code else None

    return tracer, seen


def sc_r4_p1_3_gate_signal_at_every_line(m: Any) -> None:
    """A first SIGTERM at EVERY line of run_gate's own frame (finally entry included) either
    escapes before anything was created, or leaves a FAIL report with teardown completed."""

    src = (getattr(m, "__rk_source__", None) or HARNESS.read_text(encoding="utf-8")).splitlines()
    body_line = 1 + src.index("                gate_body()")

    def run(fire_at: int | None) -> tuple[Any, FakeCluster, m.SignalGuard, dict[str, int]]:
        clock = FakeClock()
        cl = FakeCluster(m, clock)
        guard = m.SignalGuard()
        tracer, seen = _trace_line_events(m.run_gate.__code__, fire_at, lambda: guard.handle(signal.SIGTERM))
        seen["body_line"] = body_line
        with mock.patch.object(m, "CLOCK", clock), mock.patch.object(m, "SLEEP", clock.sleep), mock.patch.object(
            m, "log", lambda _msg: None
        ), mock.patch.object(m, "SIGNALS", guard):
            sys.settrace(tracer)
            try:
                out: Any = m.run_gate(cl, make_args(m), m.load_versions())
            except m.Cancelled as exc:
                out = exc
            finally:
                sys.settrace(None)
        return out, cl, guard, seen

    base, _, _, seen0 = run(None)
    total = seen0["n"]
    expect(isinstance(base, dict) and base["verdict"] == "PASS" and total > 10, f"dry run: {total}")
    for k in range(1, total + 1):
        out, cl, guard, seen = run(k)
        expect(guard.received == ["SIGTERM"], f"line event {k}: signal not delivered")
        if seen["pre_body"]:
            # Before the body starts, the signal cancels it: nothing is ever created.
            expect(cl.creates == [], f"line event {k} (line {seen['line']}): body ran despite an earlier signal")
        if isinstance(out, BaseException):
            # Escaping is only acceptable once nothing of this run is left (nothing
            # created yet, or teardown already completed).
            expect(cl.token_objects() == [] and (cl.creates == [] or cl.deletes), f"line event {k}: Cancelled escaped, leaked {cl.token_objects()}")
            continue
        expect(out["cancelled"] in (["SIGTERM"], []), f"line event {k}: {out.get('cancelled')}")
        expect(not out["cancelled"] or out["verdict"] == "FAIL", f"line event {k}: cancelled report must fail")
        # main() re-snapshots every recorded signal into the published verdict.
        final = m.finalize_report({**out, "cancelled": list(guard.received)})
        expect(final["verdict"] == "FAIL" and final["exit_code"] == 128 + signal.SIGTERM, f"line event {k}: {final['verdict']}")
        expect("teardown" in out and cl.token_objects() == [], f"line event {k}: teardown skipped: {cl.token_objects()}")


def sc_r4_p1_3_node_local_signal_at_every_line(m: Any) -> None:
    """Node-local: a first SIGTERM at EVERY line of run_node_local's frame (finally entry
    included) never skips the cleanup of a spawned server / created dirs."""
    real = m.run_node_local
    code = real.__code__
    holder: dict[str, Any] = {}

    def traced(*a: Any, **kw: Any) -> dict[str, Any]:
        tracer, seen = _trace_line_events(code, holder["k"], lambda: m.SIGNALS.handle(signal.SIGTERM))
        sys.settrace(tracer)
        try:
            return real(*a, **kw)
        except m.Cancelled:
            return {"_escaped": True, "cancelled": list(m.SIGNALS.received)}
        finally:
            sys.settrace(None)
            holder["total"] = seen["n"]

    with mock.patch.object(m, "run_node_local", traced):
        holder["k"] = None
        base, _, _ = run_node_local_scenario(m)
        total = holder["total"]
        expect(base.get("verdict") == "PASS" and total > 10, f"dry run: {total} {base.get('verdict_reasons')}")
        for k in range(1, total + 1):
            holder["k"] = k
            report, node, _ = run_node_local_scenario(m)
            left = (report["_test"]["work_left"], report["_test_cgroups_left"])
            expect(report.get("cancelled") in (["SIGTERM"], []), f"line event {k}: {report.get('cancelled')}")
            if report.get("_escaped"):
                expect(left == ([], []) and all(p.reaped for p in node.procs), f"line event {k}: escaped, leaked {node.procs} {left}")
                continue
            expect(isinstance(report.get("node_local_cleanup"), dict), f"line event {k}: cleanup skipped")
            expect(left == ([], []) and all(p.reaped for p in node.procs), f"line event {k}: leaked {left} {node.procs}")
            final = m.finalize_report({**report, "cancelled": ["SIGTERM"]})  # main()'s final snapshot
            expect(final["verdict"] == "FAIL", f"line event {k}: cancelled run must fail")


def sc_r4_p1_4_populated_cgroup_keeps_run_dir(m: Any) -> None:
    """A cgroup still populated when its drain deadline expires keeps the run dir (and itself)."""
    report, _, _ = run_node_local_scenario(m, populate_cgroup=True)
    cln = report["node_local_cleanup"]
    expect(cln["descendants_drained"] is True, "the process scan alone is clean here")
    expect(cln["cgroup"]["removed"] is False and "still populated after cgroup.kill" in (cln["cgroup"].get("error") or ""), f"{cln['cgroup']}")
    expect(cln["run_dir"]["removed"] is False and "cgroup not confirmed empty" in (cln["run_dir"].get("error") or ""), f"{cln['run_dir']}")
    expect(len(report["_test"]["work_left"]) == 1 and len(report["_test_cgroups_left"]) == 1, f"{report['_test']}")
    expect(report["verdict"] == "FAIL" and cln["clean"] is False, "must fail")


def _populated_run_dir(m: Any, anchor: str) -> tuple[Any, int, pathlib.Path]:
    base = f"{anchor}/base"
    base_fd = m.open_trusted_dir(base, anchor=anchor, create_leaf=True, euid=os.geteuid())
    rd = m.acquire_run_dir(base, base_fd)
    mnt = pathlib.Path(rd.path, "sub", "bindmnt")
    mnt.mkdir(parents=True)
    (mnt / "victim").write_text("v", encoding="utf-8")
    pathlib.Path(rd.path, "top").write_text("t", encoding="utf-8")
    return rd, base_fd, mnt


def k_r4_p1_4_run_dir_requires_both(m: Any) -> None:
    """Each condition alone keeps the run dir: an undrained process scan (no cgroup at all)."""
    with tempfile.TemporaryDirectory(prefix="rk-r4both-") as anchor:
        os.chmod(anchor, 0o700)
        rd, base_fd, _ = _populated_run_dir(m, anchor)
        me = os.getpid()
        ops = m.NodeOps(
            reap=lambda _keep: None,
            proc_table=lambda: {me: (1, me, me, 1), 7777: (me, 7777, 7777, 77)},  # an unkillable child of ours
            pidfd_open=lambda _pid: os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC),
            proc_starttime=lambda _pid: 77,
            pidfd_send_signal=lambda _fd, _sig: None,
            killpg=lambda _pg, _sig: None,
            getpid=lambda: me,
            drain_timeout_s=0.05,
        )
        try:
            out = m.node_local_cleanup(None, rd, None, False, ops)
            expect(out["descendants_drained"] is False and out["run_dir"]["removed"] is False, f"{out}")
            expect("processes not confirmed gone" in (out["run_dir"].get("error") or ""), f"{out['run_dir']}")
            expect(os.path.isdir(rd.path) and out["clean"] is False, "run dir must stay while a process lives")
            expect(rd.base_fd == -1 and rd.dir_fd == -1, "cleanup closes the pinned fds")
        finally:
            rd.close()  # idempotent; also owns base_fd


def k_r4_p1_5_rmtree_mount_id(m: Any) -> None:
    """A subdirectory on another mount (same st_dev, e.g. a late same-filesystem bind mount) is
    never descended; an unreadable mount ID fails closed."""
    real_mnt = m.fd_mnt_id
    for mode in ("other_mount", "unreadable"):
        with tempfile.TemporaryDirectory(prefix="rk-r4mnt-") as anchor:
            os.chmod(anchor, 0o700)
            rd, base_fd, mnt = _populated_run_dir(m, anchor)
            ino = os.stat(mnt).st_ino

            def fake_mnt(fd: int) -> int:
                if os.fstat(fd).st_ino == ino:
                    if mode == "unreadable":
                        raise m.VerificationError(f"/proc/self/fdinfo/{fd} has no mnt_id")
                    return real_mnt(fd) + 1
                return real_mnt(fd)

            try:
                with mock.patch.object(m, "fd_mnt_id", fake_mnt):
                    res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)
                expect(res["removed"] is False and res["error"], f"{mode}: {res}")
                expect((mnt / "victim").read_text(encoding="utf-8") == "v", f"{mode}: files beyond the mount must survive")
            finally:
                rd.close_dir()
                os.close(base_fd)


_BIND_DRIVER = r"""
import os, pathlib, subprocess, sys
sys.path.insert(0, sys.argv[1])
import test_seaweedfs_csi as m
anchor = sys.argv[2]
os.chmod(anchor, 0o700)
src = pathlib.Path(anchor, "src")
src.mkdir()
(src / "keep").write_text("k", encoding="utf-8")
base_fd = m.open_trusted_dir(f"{anchor}/base", anchor=anchor, create_leaf=True, euid=os.geteuid())
rd = m.acquire_run_dir(f"{anchor}/base", base_fd)
target = pathlib.Path(rd.path, "sub", "b")
target.mkdir(parents=True)
subprocess.run(["mount", "--bind", str(src), str(target)], check=True)
res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)  # a stale (pre-mount) mountinfo snapshot
print("RESULT", res["removed"], (src / "keep").exists())
"""


def k_r4_p1_5_real_bind_mount(m: Any) -> None:
    """Real same-filesystem bind mount (unprivileged user + mount namespace) after the mountinfo
    snapshot: removal refuses to cross it and the mounted source survives."""
    with tempfile.TemporaryDirectory(prefix="rk-r4bind-") as d:
        probe = subprocess.run(["unshare", "-rm", "true"], capture_output=True, check=False)
        if probe.returncode != 0:
            raise unittest.SkipTest("unprivileged user + mount namespaces unavailable")
        hd = _harness_dir(m, d)
        drv = pathlib.Path(d, "bind.py")
        drv.write_text(_BIND_DRIVER, encoding="utf-8")
        anchor = pathlib.Path(d, "a")
        anchor.mkdir()
        proc = subprocess.run(
            ["unshare", "-rm", sys.executable, "-B", str(drv), hd, str(anchor)], capture_output=True, text=True, timeout=60, check=False
        )
        expect(proc.returncode == 0 and "RESULT False True" in proc.stdout, f"{proc.stdout} {proc.stderr[-1500:]}")


def k_r4_p1_6_rmdir_swap_detected(m: Any) -> None:
    """A replacement swapped in between the identity check and rmdir(name) is what gets removed:
    only the pinned fd's st_nlink == 0 may report the run dir removed."""
    with tempfile.TemporaryDirectory(prefix="rk-r4rm-") as anchor:
        os.chmod(anchor, 0o700)
        rd, base_fd, _ = _populated_run_dir(m, anchor)
        moved = f"{anchor}/base/moved-original"
        real_rmdir = os.rmdir

        def swapping_rmdir(path: Any, *, dir_fd: int | None = None) -> None:
            if path == rd.name and dir_fd == rd.base_fd:
                os.rename(rd.path, moved)
                os.mkdir(rd.path, 0o700)  # empty replacement at the same name
            real_rmdir(path, dir_fd=dir_fd)

        try:
            with mock.patch.object(m.os, "rmdir", swapping_rmdir):
                res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)
            expect(res["removed"] is False and "still linked" in (res["error"] or ""), f"{res}")
            expect(os.path.isdir(moved), "the pinned original still exists (emptied)")
        finally:
            rd.close_dir()
            os.close(base_fd)
    # Without a swap the pinned inode really is unlinked.
    with tempfile.TemporaryDirectory(prefix="rk-r4rm2-") as anchor:
        os.chmod(anchor, 0o700)
        rd, base_fd, _ = _populated_run_dir(m, anchor)
        try:
            res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)
            expect(res["removed"] is True and not os.path.exists(rd.path), f"{res}")
        finally:
            rd.close_dir()
            os.close(base_fd)


def k_r4_p1_7_item_schemas(m: Any) -> None:
    """Metadata-only / incomplete items fail closed for every kind the harness filters."""
    meta = {"metadata": {"name": "x", "namespace": "ns"}}
    good = {
        "StorageClass": {**meta, "provisioner": "p"},
        "PersistentVolume": {**meta, "spec": {"csi": {"driver": "d"}}},
        "PersistentVolumeClaim": {**meta, "spec": {}},
        "VolumeAttachment": {**meta, "spec": {"attacher": "a", "nodeName": "n", "source": {"persistentVolumeName": "pv"}}},
        "CSINode": {**meta, "spec": {"drivers": [{"name": "d", "nodeID": "n"}]}},
        "Pod": {**meta, "spec": {"nodeName": "n"}, "status": {}},
    }
    for kind, item in good.items():
        expect(m.list_envelope({"items": [item]}, kind, kind) == [item], f"{kind}: valid item accepted")
        expect_raises(m, lambda k=kind: m.list_envelope({"items": [copy.deepcopy(meta)]}, k, k), f"malformed {kind} list response")
    expect(m.list_envelope({"items": [{**meta, "spec": {"drivers": None}}]}, "CSINode", "CSINode") != [], "drivers: null is an empty list")
    bad = [
        ("VolumeAttachment", {**meta, "spec": {"nodeName": "n", "source": {"persistentVolumeName": "pv"}}}),
        ("VolumeAttachment", {**meta, "spec": {"attacher": "a", "nodeName": "n"}}),
        ("VolumeAttachment", {**meta, "spec": {"attacher": "a", "source": {"persistentVolumeName": "pv"}}}),
        ("VolumeAttachment", {**meta, "spec": {"attacher": "a", "nodeName": "n", "source": {}}}),
        ("CSINode", {**meta, "spec": {}}),
        ("CSINode", {**meta, "spec": {"drivers": [{"nodeID": "n"}]}}),
        ("CSINode", {**meta, "spec": {"drivers": {}}}),
        ("Pod", {**meta, "spec": {}}),
        ("Pod", {**meta, "status": {}}),
        ("StorageClass", {**meta}),
        ("PersistentVolume", {**meta, "spec": {"csi": {}}}),
        ("PersistentVolumeClaim", {"metadata": {"name": "x"}, "spec": {}}),
    ]
    for kind, item in bad:
        expect_raises(m, lambda k=kind, i=item: m.list_envelope({"items": [i]}, k, k), f"malformed {kind} list response")
    expect_raises(m, lambda: m.list_envelope({"items": [{"metadata": {}}]}, "X"), "has no metadata.name")


def sc_r4_p1_7_metadata_only_items(m: Any) -> None:
    """Metadata-only VolumeAttachment / CSINode / Pod list items never certify absence."""
    meta_only = {"items": [{"metadata": {"name": "ghost"}}]}
    for path, key in (
        ("/apis/storage.k8s.io/v1/volumeattachments", "volume_attachments_gone"),
        ("/apis/storage.k8s.io/v1/csinodes", "csinode_unregistered"),
    ):
        clock = FakeClock()
        cl = FakeCluster(m, clock)

        def malform(c: FakeCluster, p: str = path) -> None:
            c.list_override[p] = copy.deepcopy(meta_only)

        cl.delete_hooks["Namespace"] = malform
        report, _ = run_scenario(m, cl)
        td = report["teardown"]
        expect(td.get(key) is False and td["clean"] is False, f"{path}: metadata-only item must not prove cleanup: {td}")
        expect(report["passed"] is False and report["criteria"]["teardown_clean"]["ok"] is False, f"{path}: FAIL")

        clock = FakeClock()
        cl = FakeCluster(m, clock)
        cl.list_override[path] = copy.deepcopy(meta_only)
        report, _ = run_scenario(m, cl)
        expect("malformed" in (report.get("error") or "") and cl.creates == [], f"{path}: preflight must refuse: {report.get('error')}")

    clock = FakeClock()
    cl = FakeCluster(m, clock)
    n = names_for(m)
    pods = f"/api/v1/namespaces/{n.namespace}/pods?labelSelector=app%3D{n.release}-node"
    cl.list_override[pods] = copy.deepcopy(meta_only)
    report, _ = run_scenario(m, cl)
    expect(report["criteria"]["csi_driver_registered"]["ok"] is False and report["passed"] is False, f"{report.get('error')}")
    expect("malformed node plugin Pods" in (report.get("error") or ""), f"{report.get('error')}")


def _read_at(name: str, dir_fd: int | None) -> bytes:
    fd = os.open(name, os.O_RDONLY, dir_fd=dir_fd)
    try:
        return os.read(fd, 1 << 20)
    finally:
        os.close(fd)


def _sigterm_blocked() -> bool:
    return signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, [])


def _publish(m: Any, guard: Any, report_out: str | None, *, patches: list[Any] = (), emit: Callable[[str], None] | None = None) -> tuple[int, list[str]]:
    stdout: list[str] = []

    def emit_stdout(t: str) -> bool:
        stdout.append(t)
        if emit is not None:
            emit(t)
        return True

    with contextlib.ExitStack() as st:
        for pt in (mock.patch.object(m, "SIGNALS", guard), mock.patch.object(m, "emit_stdout", emit_stdout), mock.patch.object(m, "log", lambda _msg: None), *patches):
            st.enter_context(pt)
        with guard.shielded():
            rc = m.finalize_and_publish(_passing_report(m), report_out)
    return rc, stdout


def k_r4_p1_8_publication_boundary(m: Any) -> None:
    """One atomic boundary: a signal before the commit decision never lets a PASS be renamed into
    place (FAIL + cancelled, exit 128+signum); the commit runs with SIGTERM blocked; after the
    commit, signals are absorbed and change nothing."""
    real_replace, real_write_temp = os.replace, m.ReportFile.write_temp
    for when in ("write_temp", "inside_replace", "after_commit", "none"):
        with tempfile.TemporaryDirectory(prefix="rk-r4pub-") as d:
            out = pathlib.Path(d, "report.json")
            guard = m.SignalGuard()
            renamed: list[dict[str, Any]] = []
            calls = {"replace": 0}

            def spy_replace(src: Any, dst: Any, *, src_dir_fd: Any = None, dst_dir_fd: Any = None) -> None:
                calls["replace"] += 1
                expect(_sigterm_blocked(), "os.replace must run with SIGTERM blocked")
                if when == "inside_replace" and calls["replace"] == 1:
                    guard.handle(signal.SIGTERM)
                renamed.append(json.loads(_read_at(src, src_dir_fd)))
                real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

            def write_temp(self: Any, data: bytes) -> None:
                real_write_temp(self, data)
                if when == "write_temp" and not guard.received:
                    guard.handle(signal.SIGTERM)

            def emit(_t: str) -> None:
                if when == "after_commit":
                    guard.handle(signal.SIGTERM)

            rc, stdout = _publish(
                m, guard, str(out),
                patches=[mock.patch.object(m.os, "replace", spy_replace), mock.patch.object(m.ReportFile, "write_temp", write_temp)],
                emit=emit,
            )
            published = json.loads(out.read_text(encoding="utf-8"))
            expect(len(stdout) == 1 and json.loads(stdout[0]) == published, f"{when}: stdout copy == file")
            expect(rc == published["exit_code"], f"{when}: rc {rc} vs file exit_code {published['exit_code']}")
            expect(not [p for p in os.listdir(d) if p.endswith(".tmp")], f"{when}: temp left")
            if when == "write_temp":
                expect(published["verdict"] == "FAIL" and published["cancelled"] == ["SIGTERM"], f"{when}: {published['verdict_reasons']}")
                expect(rc == 128 + signal.SIGTERM, f"{when}: exit {rc}")
            else:
                # R5 P1-1: inside os.replace is past the commit decision: absorbed, never republished.
                expect(published["verdict"] == "PASS" and rc == 0 and published["cancelled"] == [], f"{when}: {published['verdict_reasons']}")
            want_history = ["FAIL"] if when == "write_temp" else ["PASS"]
            expect([r["verdict"] for r in renamed] == want_history, f"{when}: rename history {[r['verdict'] for r in renamed]}")
            # Post-commit: the guard absorbs (never raises), even with no shield left.
            guard.handle(signal.SIGINT)
            expect(not _sigterm_blocked(), "signal mask restored")
    # stdout-only publication follows the same boundary.
    for when in ("snapshot", "after_commit"):
        guard = m.SignalGuard()
        real_fin = m.finalize_report
        n = {"fin": 0}

        def fin(r: dict[str, Any]) -> dict[str, Any]:
            n["fin"] += 1
            if when == "snapshot" and n["fin"] == 1:
                guard.handle(signal.SIGTERM)
            return real_fin(r)

        rc, stdout = _publish(
            m, guard, None, patches=[mock.patch.object(m, "finalize_report", fin)],
            emit=(lambda _t: guard.handle(signal.SIGTERM)) if when == "after_commit" else None,
        )
        got = json.loads(stdout[0])
        want = ("FAIL", 128 + signal.SIGTERM) if when == "snapshot" else ("PASS", 0)
        expect((got["verdict"], rc) == want and got["exit_code"] == rc, f"stdout {when}: {got['verdict']} rc {rc}")
        guard.handle(signal.SIGINT)  # committed to stdout: absorbed, never raised


def k_r4_p1_9_publication_errors(m: Any) -> None:
    """Rename failure: dest untouched, stdout FAIL, exit 1. Dir fsync / dir close EIO after the
    rename: the committed PASS is retracted (FAIL in place), stdout FAIL, exit 1."""
    real_fsync, real_close = os.fsync, os.close

    def is_dir(fd: int) -> bool:
        try:
            return stat.S_ISDIR(os.fstat(fd).st_mode)
        except OSError:
            return False

    for case in ("replace", "dir_fsync", "dir_close", "open_dir"):
        with tempfile.TemporaryDirectory(prefix="rk-r4err-") as d:
            out = pathlib.Path(d, "report.json")
            guard = m.SignalGuard()
            hits = {"n": 0}

            def bad_replace(*_a: Any, **_k: Any) -> None:
                raise OSError(errno.EIO, "injected rename failure")

            def bad_fsync(fd: int) -> None:
                if is_dir(fd) and hits["n"] == 0:
                    hits["n"] += 1
                    raise OSError(errno.EIO, "injected dir fsync failure")
                real_fsync(fd)

            def bad_close(fd: int) -> None:
                first = is_dir(fd) and hits["n"] == 0
                real_close(fd)
                if first:
                    hits["n"] += 1
                    raise OSError(errno.EIO, "injected dir close failure")

            patches = {
                "replace": [mock.patch.object(m.os, "replace", bad_replace)],
                "dir_fsync": [mock.patch.object(m.os, "fsync", bad_fsync)],
                "dir_close": [mock.patch.object(m.os, "close", bad_close)],
                "open_dir": [],
            }[case]
            target = str(out) if case != "open_dir" else f"{d}/missing-dir/report.json"
            rc, stdout = _publish(m, guard, target, patches=patches)
            expect(len(stdout) == 1, f"{case}: exactly one stdout copy, after publication: {len(stdout)}")
            got = json.loads(stdout[0])
            expect(rc == 1 and got["verdict"] == "FAIL" and got["exit_code"] == 1, f"{case}: rc {rc} stdout {got['verdict']}")
            expect("injected" in (got.get("publication_error") or "") or case == "open_dir", f"{case}: {got.get('publication_error')}")
            rec = got.get("publication_recovery") or {}
            if case in ("replace", "open_dir"):
                expect(not out.exists(), f"{case}: dest must never receive the verdict")
                expect(rec.get("committed") is False and rec.get("retracted") is False, f"{case}: {rec}")
            else:
                published = json.loads(out.read_text(encoding="utf-8"))
                expect(published == got, f"{case}: committed PASS must be retracted to the FAIL report: {published['verdict']}")
                expect(rec.get("retracted") is True and rec.get("error") is None, f"{case}: {rec}")
            expect(not [p for p in os.listdir(d) if p.endswith(".tmp")], f"{case}: temp left")


# --- Astra R5 P1-1 .. P1-8 ------------------------------------------------------


def _is_dir_fd(fd: int) -> bool:
    try:
        return stat.S_ISDIR(os.fstat(fd).st_mode)
    except OSError:
        return False


def _history_spy(history: list[str], name: str) -> Callable[..., None]:
    """os.replace spy: records the verdict of every file renamed onto `name` (the full history)."""
    real_replace = os.replace

    def spy(src: Any, dst: Any, *, src_dir_fd: Any = None, dst_dir_fd: Any = None) -> None:
        if os.path.basename(str(dst)) == name:
            history.append(json.loads(_read_at(src, src_dir_fd))["verdict"])
        real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    return spy


def k_r5_p1_1_single_verdict(m: Any) -> None:
    """Exactly one verdict is ever readable at the destination. A signal held by the kernel before
    the pre-commit check: only FAIL is ever renamed in (exit 128+signum). A signal during the dir
    fsync after os.replace (delivered by the kernel when the mask is restored, or recorded by the
    guard): only PASS is ever renamed in, the signal is absorbed, exit 0. Only an actual dir fsync
    OSError retracts a committed PASS."""
    real_fsync, real_collect = os.fsync, m.collect_held_signals
    me = threading.get_ident()
    for case in ("held_before_check", "kernel_during_dir_fsync", "guard_during_dir_fsync", "dir_fsync_eio_and_signal"):
        with tempfile.TemporaryDirectory(prefix="rk-r5pub-") as d:
            out = pathlib.Path(d, "report.json")
            guard = m.SignalGuard()
            history: list[str] = []
            n = {"collect": 0, "fsync": 0}

            def collect() -> None:
                n["collect"] += 1
                if case == "held_before_check" and n["collect"] == 1:
                    signal.pthread_kill(me, signal.SIGTERM)  # blocked: held by the kernel
                real_collect()

            def fsync(fd: int) -> None:
                if _is_dir_fd(fd) and n["fsync"] == 0:
                    n["fsync"] += 1
                    if case == "kernel_during_dir_fsync":
                        signal.pthread_kill(me, signal.SIGTERM)  # blocked: delivered after the commit
                    elif case in ("guard_during_dir_fsync", "dir_fsync_eio_and_signal"):
                        guard.handle(signal.SIGTERM)
                    if case == "dir_fsync_eio_and_signal":
                        raise OSError(errno.EIO, "injected dir fsync failure")
                real_fsync(fd)

            previous = signal.signal(signal.SIGTERM, guard.handle)  # a stray delivery reaches the guard, never kills us
            try:
                rc, stdout = _publish(m, guard, str(out), patches=[
                    mock.patch.object(m.os, "replace", _history_spy(history, out.name)),
                    mock.patch.object(m.os, "fsync", fsync),
                    mock.patch.object(m, "collect_held_signals", collect),
                ])
            finally:
                signal.signal(signal.SIGTERM, previous)
            published = json.loads(out.read_text(encoding="utf-8"))
            got = json.loads(stdout[0])
            expect(len(stdout) == 1 and got == published, f"{case}: stdout copy == file")
            expect(rc == published["exit_code"], f"{case}: rc {rc} vs file exit_code {published['exit_code']}")
            expect(guard.received == ["SIGTERM"], f"{case}: the signal must be recorded: {guard.received}")
            expect(not [p for p in os.listdir(d) if p.endswith(".tmp")], f"{case}: temp left")
            if case == "held_before_check":
                expect(history == ["FAIL"], f"{case}: a PASS was renamed into place: {history}")
                expect(published["cancelled"] == ["SIGTERM"] and rc == 128 + signal.SIGTERM, f"{case}: {published['verdict_reasons']} rc {rc}")
            elif case == "dir_fsync_eio_and_signal":
                expect(history == ["PASS", "FAIL"], f"{case}: only the dir fsync error retracts: {history}")
                expect(published["verdict"] == "FAIL" and rc == 1, f"{case}: {published['verdict_reasons']} rc {rc}")
                expect((published.get("publication_recovery") or {}).get("retracted") is True, f"{case}: {published.get('publication_recovery')}")
            else:
                expect(history == ["PASS"], f"{case}: a committed PASS was republished: {history}")
                expect(published["verdict"] == "PASS" and rc == 0 and published["cancelled"] == [], f"{case}: {published['verdict_reasons']} rc {rc}")
            guard.handle(signal.SIGINT)  # committed: absorbed, never raised
            expect(not _sigterm_blocked(), f"{case}: signal mask restored")


def k_r5_p1_2_retraction_pinned(m: Any) -> None:
    """A post-rename failure retracts through the PINNED parent directory and only while the
    destination still names the committed inode; the outcome is machine-readable
    (`publication_recovery`) on stdout."""
    real_fsync, real_replace, real_unlink = os.fsync, os.replace, os.unlink
    for case in ("parent_moved", "parent_moved_replace_fails", "dest_swapped", "replace_and_unlink_fail", "replace_fails_unlink_ok"):
        with tempfile.TemporaryDirectory(prefix="rk-r5ret-") as d:
            pub_dir = pathlib.Path(d, "pub")
            pub_dir.mkdir()
            out = pub_dir / "report.json"
            moved = pathlib.Path(d, "pub-moved")
            guard = m.SignalGuard()
            n = {"fsync": 0, "replace": 0}

            def fsync(fd: int) -> None:
                if _is_dir_fd(fd) and n["fsync"] == 0:
                    n["fsync"] += 1
                    if case in ("parent_moved", "parent_moved_replace_fails"):
                        os.rename(pub_dir, moved)  # the committed report moves with its directory
                        pub_dir.mkdir()
                        out.write_text("DECOY", encoding="utf-8")
                    elif case == "dest_swapped":
                        pathlib.Path(d, "pub", "foreign").write_text("FOREIGN", encoding="utf-8")
                        real_replace(pub_dir / "foreign", out)
                    raise OSError(errno.EIO, "injected dir fsync failure")
                real_fsync(fd)

            def replace(src: Any, dst: Any, *, src_dir_fd: Any = None, dst_dir_fd: Any = None) -> None:
                n["replace"] += 1
                if n["replace"] > 1 and case in ("replace_and_unlink_fail", "replace_fails_unlink_ok", "parent_moved_replace_fails"):
                    raise OSError(errno.EIO, "injected retraction rename failure")
                real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

            def unlink(path: Any, *, dir_fd: Any = None) -> None:
                if case == "replace_and_unlink_fail" and os.path.basename(str(path)) == "report.json":
                    raise OSError(errno.EACCES, "injected unlink failure")
                real_unlink(path, dir_fd=dir_fd)

            rc, stdout = _publish(m, guard, str(out), patches=[
                mock.patch.object(m.os, "fsync", fsync),
                mock.patch.object(m.os, "replace", replace),
                mock.patch.object(m.os, "unlink", unlink),
            ])
            got = json.loads(stdout[0])
            rec = got.get("publication_recovery") or {}
            expect(rc == 1 and got["verdict"] == "FAIL" and got["exit_code"] == 1, f"{case}: rc {rc} {got['verdict']}")
            expect(rec.get("committed") is True and isinstance(rec.get("retracted"), bool) and "error" in rec, f"{case}: {rec}")
            for where in (pub_dir, moved):
                expect(not (where.exists() and [p for p in os.listdir(where) if p.endswith(".tmp")]), f"{case}: temp left in {where}")
            if case == "parent_moved":
                expect(out.read_text(encoding="utf-8") == "DECOY", f"{case}: the file now at the old path is not ours: untouched")
                expect(json.loads((moved / "report.json").read_text(encoding="utf-8")) == got, f"{case}: retracted in the pinned dir")
                expect(rec["retracted"] is True and rec["error"] is None, f"{case}: {rec}")
            elif case == "parent_moved_replace_fails":
                expect(out.read_text(encoding="utf-8") == "DECOY", f"{case}: never unlinked by pathname")
                expect(not (moved / "report.json").exists() and rec["retracted"] is True and rec["action"] == "removed", f"{case}: {rec}")
            elif case == "dest_swapped":
                expect(out.read_text(encoding="utf-8") == "FOREIGN", f"{case}: a file that is not the committed inode is never touched")
                expect(rec["retracted"] is False and "no longer names" in (rec["error"] or ""), f"{case}: {rec}")
            elif case == "replace_and_unlink_fail":
                expect(json.loads(out.read_text(encoding="utf-8"))["verdict"] == "PASS", f"{case}: nothing could be done on disk")
                expect(rec["retracted"] is False and "could not replace" in (rec["error"] or ""), f"{case}: stdout must say so: {rec}")
            else:
                expect(not out.exists() and rec["retracted"] is True and rec["action"] == "removed", f"{case}: {rec}")
    # The parent is opened O_NOFOLLOW: a symlinked final directory is refused, never published through.
    with tempfile.TemporaryDirectory(prefix="rk-r5sym-") as d:
        real = pathlib.Path(d, "real")
        real.mkdir()
        os.symlink(real, pathlib.Path(d, "link"))
        rc, stdout = _publish(m, m.SignalGuard(), f"{d}/link/report.json")
        got = json.loads(stdout[0])
        expect(rc == 1 and got.get("publication_error") and not (real / "report.json").exists(), f"symlinked parent: rc {rc} {got.get('publication_error')}")


def sc_r5_p1_3_readiness_never_reaps(m: Any) -> None:
    """A server that exits before /readyz is detected WITHOUT reaping it: cleanup still holds the
    leader (exit status + session identity) and reaps it exactly once, last."""
    report, node, _ = run_node_local_scenario(m, server_starts=False)
    cln = report["node_local_cleanup"]
    expect("exited rc=1" in (report.get("error") or ""), f"{report.get('error')}")
    expect("poll_reaped" not in node.events, f"readiness must never reap the server: {node.events}")
    expect(cln.get("leader_lost") is None and cln["server"].get("leader_reaped") is True, f"{cln}")
    expect(cln["server"]["exit_code"] == 1 and node.events.count("reap_leader") == 1, f"{cln['server']} {node.events}")
    expect(report["verdict"] == "FAIL", "an early exit fails")


_HOPPER = r"""
import os, signal, sys, time
pidfile, succfile = sys.argv[1], sys.argv[2]
if os.fork() == 0:
    def hop(*_a):
        if os.fork() == 0:  # the successor, same process group
            with open(succfile + ".tmp", "w") as fh:
                fh.write(str(os.getpid()))
            os.rename(succfile + ".tmp", succfile)
            time.sleep(300)
            os._exit(0)
        os._exit(0)  # the helper itself exits at once
    signal.signal(signal.SIGUSR1, hop)
    with open(pidfile + ".tmp", "w") as fh:
        fh.write(str(os.getpid()))
    os.rename(pidfile + ".tmp", pidfile)
    while True:
        time.sleep(1)
os._exit(0)  # the group leader exits; we keep it unreaped
"""


def k_r5_p1_4_frozen_group_scan(m: Any) -> None:
    """A group member that forks a successor and exits between listdir("/proc") and the read of
    its stat never lets the group read as empty: the group is frozen (SIGSTOP) before the scan."""
    with tempfile.TemporaryDirectory(prefix="rk-r5hop-") as d:
        pidfile, succfile = pathlib.Path(d, "helper.pid"), pathlib.Path(d, "succ.pid")
        leader = subprocess.Popen([sys.executable, "-I", "-c", _HOPPER, str(pidfile), str(succfile)], start_new_session=True)
        try:
            helper = _wait_pid(pidfile)
            deadline = time.monotonic() + 5.0
            while m.peek_exit(leader.pid) is None and time.monotonic() < deadline:
                time.sleep(0.01)
            real_listdir = os.listdir
            fired = {"n": 0}

            def racing_listdir(path: Any = ".") -> list[str]:
                names = real_listdir(path)
                if path == "/proc" and not fired["n"]:
                    fired["n"] += 1
                    os.kill(helper, signal.SIGUSR1)  # fork a successor + exit, right after the listing
                    end = time.monotonic() + 1.0
                    while time.monotonic() < end and not (succfile.exists() and _proc_gone(helper, 0.0)):
                        time.sleep(0.01)
                return names  # already stale if the helper could hop

            with mock.patch.object(m.os, "listdir", racing_listdir):
                live = m.group_has_live_members(leader.pid, leader.pid)
            expect(fired["n"] == 1, "the race hook must run")
            expect(live is True, "a member that hops mid-scan must never certify its group empty")
            succ = _wait_pid(succfile)  # continued after the scan: the hop happens now
            expect(m.group_has_live_members(leader.pid, leader.pid) is True, "the successor is a live member")
            os.killpg(leader.pid, signal.SIGKILL)
            expect(_proc_gone(succ), "successor killed")
            expect(m.group_has_live_members(leader.pid, leader.pid) is False, "only the zombie leader is left")
            expect(m.peek_exit(leader.pid) is not None, "the leader was never reaped by the check")
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(leader.pid, signal.SIGKILL)
            leader.wait()


def k_r5_p1_4_proc_errors_fail_closed(m: Any) -> None:
    """Only ENOENT / ESRCH mean "exited"; any other /proc read error is never read as an exit."""
    with tempfile.TemporaryDirectory(prefix="rk-r5proc-") as d:
        os.mkdir(f"{d}/88")  # vanished between listdir and open: no stat file
        expect(m.proc_stat_rows(d) == {}, "a vanished pid is skipped")
        os.makedirs(f"{d}/77/stat")  # an unreadable entry (EISDIR here; EACCES / EIO alike)
        try:
            m.proc_stat_rows(d)
        except (FileNotFoundError, ProcessLookupError) as exc:
            raise AssertionError(f"misclassified as gone: {exc!r}")
        except OSError:
            pass
        else:
            raise AssertionError("an unreadable /proc entry must fail closed")
    # Never our own group: the check freezes the group it inspects.
    child = subprocess.Popen(["sleep", "300"], start_new_session=True)
    try:
        with mock.patch.object(m, "proc_stat_rows", side_effect=PermissionError(errno.EACCES, "denied")):
            try:
                m.group_has_live_members(child.pid, child.pid)
            except PermissionError:
                pass
            else:
                raise AssertionError("an unreadable scan must never certify a group empty")
        expect(not _proc_gone(child.pid, 0.0) and pathlib.Path(f"/proc/{child.pid}/stat").read_bytes().split(b") ")[1][:1] != b"T", "continued after the failed scan")
    finally:
        child.kill()
        child.wait()


def sc_r5_p1_5_pidfd_reverified(m: Any) -> None:
    """Descendants are signalled only through a pidfd whose process is re-verified (starttime)
    AFTER the pidfd is opened; a recycled pid is never signalled; an unsignalable descendant is a
    survivor (no cgroup / run-dir removal)."""
    report, node, _ = run_node_local_scenario(m, descendant=True)
    ev = [e for e in node.events if e.endswith(":5555") or e.startswith("pidfd_signal:5555")]
    expect(ev[:3] == ["pidfd_open:5555", "starttime:5555", f"pidfd_signal:5555:{int(signal.SIGKILL)}"], f"open, re-verify, signal: {ev}")
    expect(node.killed == [5555] and report["node_local_cleanup"]["descendants_drained"] is True, f"{report['node_local_cleanup']}")
    for when in ("snapshot", "pidfd_open"):
        report, node, _ = run_node_local_scenario(m, descendant=True, pid_reuse=when)
        cln = report["node_local_cleanup"]
        expect(node.foreign_signals == [], f"{when}: a recycled pid must never be signalled: {node.foreign_signals}")
        expect(cln["descendants_left"] == [5555] and node.killed == [], f"{when}: {cln}")
        expect(report["verdict"] == "FAIL", f"{when}: a descendant that outlived shutdown fails")
    report, node, _ = run_node_local_scenario(m, descendant=True, pidfd_error=True)
    cln = report["node_local_cleanup"]
    expect(node.killed == [] and node.foreign_signals == [], f"never a numeric fallback: {node.events}")
    expect("5555" in (cln.get("descendants_unsignalable") or {}) and cln["descendants_drained"] is False, f"{cln}")
    expect(len(report["_test"]["work_left"]) == 1 and len(report["_test_cgroups_left"]) == 1, f"{report['_test']} {report['_test_cgroups_left']}")
    expect(report["verdict"] == "FAIL" and cln["clean"] is False, "an unsignalable descendant fails the teardown")


def k_r5_p1_5_real_pidfd(m: Any) -> None:
    """The real seams: a mismatched starttime is never signalled; a matching one is, via pidfd."""
    p = subprocess.Popen(["sleep", "300"])
    try:
        ops = m.NodeOps()
        start = m.proc_starttime(p.pid)
        expect(isinstance(start, int) and start > 0, f"starttime {start}")
        expect(m.read_proc_table()[p.pid][3] == start, "the snapshot carries the same starttime")
        expect(m.signal_descendant(ops, p.pid, start + 1, signal.SIGKILL) == "stale", "another process under the same pid")
        expect(p.poll() is None, "a stale snapshot entry must never be signalled")
        expect(m.signal_descendant(ops, p.pid, None, signal.SIGKILL).startswith("unsignalable"), "no starttime: survivor")
        expect(m.signal_descendant(ops, p.pid, start, signal.SIGKILL) == "signalled", "verified: signalled")
        expect(p.wait(timeout=5) == -signal.SIGKILL, f"rc {p.returncode}")
        expect(not hasattr(ops, "kill"), "no numeric kill seam")
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()


def sc_r5_p1_6_cgroup_removal_pinned(m: Any) -> None:
    """A cgroup renamed away (name gone, cgroup alive) or swapped under its name right before
    rmdir is never reported removed, so it never authorizes the run-dir removal."""
    for tamper, needle in (("rename_away", "identity"), ("swap_at_rmdir", "still linked")):
        report, _node, _ = run_node_local_scenario(m, cgroup_tamper=tamper)
        cln = report["node_local_cleanup"]
        expect(cln["descendants_drained"] is True, f"{tamper}: processes are clean here")
        expect(cln["cgroup"]["removed"] is False and needle in (cln["cgroup"].get("error") or ""), f"{tamper}: {cln['cgroup']}")
        expect(cln["run_dir"]["removed"] is False and "cgroup not confirmed" in (cln["run_dir"].get("error") or ""), f"{tamper}: {cln['run_dir']}")
        expect(len(report["_test"]["work_left"]) == 1, f"{tamper}: the run dir must stay: {report['_test']}")
        expect(report["verdict"] == "FAIL" and cln["clean"] is False, f"{tamper}: must fail")
    with tempfile.TemporaryDirectory(prefix="rk-r5cg-") as root:
        os.chmod(root, 0o700)
        cg = m.create_owned_cgroup(root, "rkswfs-r5")
        try:
            expect(cg.root_fd >= 0 and not os.get_inheritable(cg.root_fd), "the parent is pinned (CLOEXEC)")
            expect(m.remove_owned_cgroup(cg) == (True, None) and not os.path.exists(cg.path), "plain removal")
        finally:
            cg.close()
        expect(cg.root_fd == -1 and cg.dir_fd == -1, "close drops both pins")


def k_r5_p1_7_child_swap(m: Any) -> None:
    """A child directory swapped out right before its rmdir(name) (the emptied original moved out
    of the tree, an empty decoy left under the name) is detected on the still-open child fd."""
    with tempfile.TemporaryDirectory(prefix="rk-r5child-") as anchor:
        os.chmod(anchor, 0o700)
        rd, base_fd, mnt = _populated_run_dir(m, anchor)
        stolen = pathlib.Path(anchor, "stolen")
        real_rmdir = os.rmdir

        def swapping_rmdir(path: Any, *, dir_fd: int | None = None) -> None:
            if path == mnt.name and dir_fd is not None:
                os.rename(mnt, stolen)
                os.mkdir(mnt, 0o700)
            real_rmdir(path, dir_fd=dir_fd)

        try:
            with mock.patch.object(m.os, "rmdir", swapping_rmdir):
                res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)
            expect(res["removed"] is False and "still linked" in (res["error"] or ""), f"{res}")
            expect(stolen.is_dir(), "the pinned original still exists elsewhere")
        finally:
            rd.close_dir()
            os.close(base_fd)


def k_r5_p1_8_restart_count(m: Any) -> None:
    """restartCount must be an explicit non-negative int in the Pod validator AND the reader."""
    def pod(cs: list[Any]) -> dict[str, Any]:
        return {"metadata": {"name": "c", "namespace": "ns"}, "spec": {}, "status": {"phase": "Running", "containerStatuses": cs}}

    for bad in ({}, {"restartCount": None}, {"restartCount": True}, {"restartCount": False}, {"restartCount": "0"}, {"restartCount": -1}, {"restartCount": 0.0}):
        entry = [{"name": "csi-provisioner", **bad}]
        expect_raises(m, lambda e=entry: m.container_restarts(pod(e), "csi-provisioner"), "restartCount")
        expect(m._schema_pod(pod(entry)) is not None, f"validator accepted {bad}")
        expect_raises(m, lambda e=entry: m.list_envelope({"items": [pod(e)]}, "CSI controller Pods", "Pod"), "restartCount")
    expect(m._schema_pod(pod([{"name": "x", "restartCount": 0}, {"restartCount": 0}])) is not None, "unnamed status entry")
    for good in (0, 3):
        expect(m.container_restarts(pod([{"name": "csi-provisioner", "restartCount": good}]), "csi-provisioner") == good, f"{good}")
        expect(m._schema_pod(pod([{"name": "csi-provisioner", "restartCount": good}])) is None, f"{good}")


def sc_r5_p1_8_missing_restart_count_fails(m: Any) -> None:
    """A csi-provisioner status without restartCount can never pass the stability criterion."""
    report, _ = run_scenario(m, restart_count_missing=True)
    expect(report["passed"] is False and report["criteria"]["leader_election_stable"]["ok"] is False, f"{report['verdict_reasons']}")
    expect("restartCount" in (report.get("error") or ""), f"{report.get('error')}")


# --- Astra R6 P1-1 .. P1-10 -----------------------------------------------------


def k_r6_p1_1_recovery_always_reported(m: Any) -> None:
    """A dir fsync EIO followed by an identity check failing with EACCES (or EIO) never lets an
    exception escape finalization: the file is left untouched (identity unverifiable), stdout
    carries FAIL + `publication_recovery{committed, retracted: False, error}`, exit 1."""
    real_fsync, real_stat = os.fsync, os.stat
    for err_no, exc_type in ((errno.EACCES, PermissionError), (errno.EIO, OSError)):
        with tempfile.TemporaryDirectory(prefix="rk-r6rec-") as d:
            out = pathlib.Path(d, "report.json")
            n = {"fsync": 0}
            logs: list[str] = []

            def fsync(fd: int) -> None:
                if _is_dir_fd(fd) and n["fsync"] == 0:
                    n["fsync"] += 1
                    raise OSError(errno.EIO, "injected dir fsync failure")
                real_fsync(fd)

            def stat_(path: Any, *a: Any, dir_fd: Any = None, **k: Any) -> Any:
                if n["fsync"] and dir_fd is not None and os.path.basename(str(path)) == out.name:
                    raise exc_type(err_no, "injected identity-check failure")
                return real_stat(path, *a, dir_fd=dir_fd, **k)

            rc, stdout = _publish(m, m.SignalGuard(), str(out), patches=[
                mock.patch.object(m.os, "fsync", fsync),
                mock.patch.object(m.os, "stat", stat_),
                mock.patch.object(m, "log", logs.append),
            ])
            got = json.loads(stdout[0])
            rec = got.get("publication_recovery") or {}
            expect(rc == 1 and got["verdict"] == "FAIL" and got["exit_code"] == 1, f"{err_no}: rc {rc} {got['verdict']}")
            expect(rec.get("committed") is True and rec.get("retracted") is False, f"{err_no}: {rec}")
            expect(exc_type.__name__ in (rec.get("error") or "") and "injected identity-check" in rec["error"], f"{err_no}: {rec}")
            expect(json.loads(out.read_text(encoding="utf-8"))["verdict"] == "PASS", f"{err_no}: an unverifiable file is never touched")
            expect(any("recovery" in line for line in logs), f"{err_no}: stderr must carry the recovery: {logs}")
            expect(not [p for p in os.listdir(d) if p.endswith(".tmp")], f"{err_no}: temp left")


def k_r6_p1_2_publication_lock(m: Any) -> None:
    """Publication and retraction for one destination are serialized by an exclusive flock held
    from before the cutoff through the retraction: a co-operating publisher that tries to replace
    the destination between our final identity check and the retraction's rename is refused, so
    its report is never silently overwritten."""
    real_fsync, real_replace = os.fsync, os.replace
    with tempfile.TemporaryDirectory(prefix="rk-r6lock-") as d:
        out = pathlib.Path(d, "report.json")
        n = {"fsync": 0, "replace": 0}
        other: dict[str, Any] = {}

        def fsync(fd: int) -> None:
            if _is_dir_fd(fd) and n["fsync"] == 0:
                n["fsync"] += 1
                raise OSError(errno.EIO, "injected dir fsync failure")
            real_fsync(fd)

        def interloper() -> None:
            try:
                m.publish_report(str(out), b'{"verdict": "OTHER"}\n')
            except Exception as exc:  # noqa: BLE001
                other["error"] = exc
            else:
                other["published"] = True

        def replace(src: Any, dst: Any, *, src_dir_fd: Any = None, dst_dir_fd: Any = None) -> None:
            n["replace"] += 1
            if n["replace"] == 2:  # the retraction's rename, after its final identity check
                t = threading.Thread(target=interloper)
                t.start()
                t.join(10)
            real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        rc, stdout = _publish(m, m.SignalGuard(), str(out), patches=[
            mock.patch.object(m.os, "fsync", fsync),
            mock.patch.object(m.os, "replace", replace),
            mock.patch.object(m, "REPORT_LOCK_TIMEOUT_S", 0.3),
        ])
        got = json.loads(stdout[0])
        expect(n["replace"] >= 2, f"the retraction must rename: {n}")
        expect("published" not in other and "another publisher holds the lock" in str(other.get("error")), f"interloper must be refused while we hold the lock: {other}")
        expect(json.loads(out.read_text(encoding="utf-8")) == got and got["verdict"] == "FAIL", "our retraction is what dest names")
        expect((got.get("publication_recovery") or {}).get("retracted") is True, f"{got.get('publication_recovery')}")
        # Released afterwards: the next publisher gets the lock at once.
        m.publish_report(str(out), b'{"verdict": "NEXT"}\n')
        expect(json.loads(out.read_text(encoding="utf-8")) == {"verdict": "NEXT"}, "lock released after finalization")
        lock = pathlib.Path(d, ".report.json.lock")
        expect(lock.is_file() and not lock.is_symlink(), "lock file lives next to the destination")
    # A planted lock symlink is never followed (O_NOFOLLOW): publication fails, nothing renamed.
    with tempfile.TemporaryDirectory(prefix="rk-r6locksym-") as d:
        victim = pathlib.Path(d, "victim")
        victim.write_text("v", encoding="utf-8")
        os.symlink(victim, pathlib.Path(d, ".report.json.lock"))
        rc, stdout = _publish(m, m.SignalGuard(), f"{d}/report.json")
        expect(rc == 1 and not pathlib.Path(d, "report.json").exists() and victim.read_text(encoding="utf-8") == "v", f"rc {rc}")


def k_r6_p1_3_cutoff_unit(m: Any) -> None:
    """The cutoff reads sigpending() after the sigtimedwait collection: a signal that arrives
    after the collection (still held by the kernel) is seen before os.replace; nothing pending ->
    no signal."""
    guard = m.SignalGuard()
    me = threading.get_ident()
    previous = signal.signal(signal.SIGTERM, guard.handle)
    try:
        with mock.patch.object(m, "SIGNALS", guard), guard.shielded():
            with m.blocked_signals():
                expect(m.signalled_before_cutoff(0) is False, "nothing pending")
            with mock.patch.object(m, "collect_held_signals", lambda: signal.pthread_kill(me, signal.SIGTERM)):
                with m.blocked_signals():
                    expect(m.signalled_before_cutoff(0) is True, "pending after the collection: before the cutoff")
            expect(guard.received == ["SIGTERM"], f"delivered once the mask is restored: {guard.received}")
    finally:
        signal.signal(signal.SIGTERM, previous)


_ZOMBIE_MAIN = r"""
import ctypes, os, sys, threading, time
pidfile = sys.argv[1]
if os.fork() == 0:
    threading.Thread(target=lambda: time.sleep(300)).start()
    with open(pidfile + ".tmp", "w") as fh:
        fh.write(str(os.getpid()))
    os.rename(pidfile + ".tmp", pidfile)
    ctypes.CDLL(None).pthread_exit(None)  # the main thread exits; the worker keeps running
os._exit(0)  # the group leader exits; we keep it unreaped
"""


def _fake_proc(root: str, rows: dict[int, str], tasks: dict[int, dict[int, str]]) -> None:
    """A /proc look-alike: /<pid>/stat and /<pid>/task/<tid>/stat (state, ppid, pgrp, session, 18 x 0, starttime)."""
    for pid, line in rows.items():
        os.makedirs(f"{root}/{pid}/task", exist_ok=True)
        pathlib.Path(root, str(pid), "stat").write_text(line, encoding="ascii")
    for pid, ts in tasks.items():
        for tid, line in ts.items():
            os.makedirs(f"{root}/{pid}/task/{tid}", exist_ok=True)
            pathlib.Path(root, str(pid), "task", str(tid), "stat").write_text(line, encoding="ascii")


def _stat_line(pid: int, state: str, ppid: int, pgrp: int, start: int = 7) -> str:
    return f"{pid} (x) {state} {ppid} {pgrp} {pgrp} " + " ".join(["0"] * 15) + f" {start} 0\n"


def k_r6_p1_5_zombie_main_thread(m: Any) -> None:
    """A member whose main thread exited (top-level stat Z) while a worker thread runs is a LIVE
    member: /proc/<pid>/task is read; an unreadable task dir fails closed. Real process too."""
    with tempfile.TemporaryDirectory(prefix="rk-r6task-") as d:
        _fake_proc(d, {100: _stat_line(100, "Z", 1, 100), 200: _stat_line(200, "Z", 100, 100)},
                   {200: {200: _stat_line(200, "Z", 100, 100), 201: _stat_line(201, "S", 100, 100)}})
        expect(m.live_group_members(100, 100, d) == [200], f"Z main thread + live worker: {m.live_group_members(100, 100, d)}")
        pathlib.Path(d, "200", "task", "201", "stat").write_text(_stat_line(201, "Z", 100, 100), encoding="ascii")
        expect(m.live_group_members(100, 100, d) == [], "every thread dead: not live")
        os.rename(f"{d}/200/task", f"{d}/200/task-gone")
        pathlib.Path(d, "200", "task").write_text("", encoding="ascii")  # unreadable as a dir (ENOTDIR)
        try:
            m.live_group_members(100, 100, d)
        except (FileNotFoundError, ProcessLookupError) as exc:
            raise AssertionError(f"misread as gone: {exc!r}")
        except OSError:
            pass
        else:
            raise AssertionError("an unreadable task dir must fail closed")
    with tempfile.TemporaryDirectory(prefix="rk-r6zm-") as d:
        pidfile = pathlib.Path(d, "member.pid")
        leader = subprocess.Popen([sys.executable, "-I", "-c", _ZOMBIE_MAIN, str(pidfile)], start_new_session=True)
        try:
            member = _wait_pid(pidfile)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not (
                m.peek_exit(leader.pid) is not None and pathlib.Path(f"/proc/{member}/stat").read_bytes().split(b") ")[1][:1] == b"Z"
            ):
                time.sleep(0.01)
            expect(pathlib.Path(f"/proc/{member}/stat").read_bytes().split(b") ")[1][:1] == b"Z", "the member's main thread is a zombie")
            expect(m.group_has_live_members(leader.pid, leader.pid) is True, "its worker thread still runs: the group is not empty")
            # The main thread is already a zombie, so _proc_gone alone
            # can return before the worker exits. A process pidfd becomes
            # readable after the last thread exits, even before reaping.
            member_fd = os.pidfd_open(member)
            try:
                exited = select.poll()
                exited.register(member_fd, select.POLLIN)
                expect(not exited.poll(0), "member still has a live worker")
                os.killpg(leader.pid, signal.SIGKILL)
                expect(any(events & select.POLLIN for _, events in exited.poll(3000)), "worker did not exit")
            finally:
                os.close(member_fd)
            expect(_proc_gone(member), "member killed")
            expect(m.group_has_live_members(leader.pid, leader.pid) is False, "only the zombie leader is left")
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(leader.pid, signal.SIGKILL)
            leader.wait()


_TERM_IGNORING_GROUP = r"""
import os, signal, sys, time
pidfile = sys.argv[1]
if os.fork() == 0:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)  # only SIGKILL stops it
    with open(pidfile + ".tmp", "w") as fh:
        fh.write(str(os.getpid()))
    os.rename(pidfile + ".tmp", pidfile)
    while True:
        time.sleep(1)
os._exit(0)
"""


def k_r6_p1_6_scan_error_escalates(m: Any) -> None:
    """An EACCES / EIO from the /proc group scan never aborts the escalation: SIGTERM and SIGKILL
    still reach the pinned group, the leader stays unreaped and the result is 'unproven' with the
    /proc error, never 'stopped'."""
    with tempfile.TemporaryDirectory(prefix="rk-r6esc-") as d:
        pidfile = pathlib.Path(d, "member.pid")
        leader = subprocess.Popen([sys.executable, "-I", "-c", _TERM_IGNORING_GROUP, str(pidfile)], start_new_session=True)
        try:
            member = _wait_pid(pidfile)
            deadline = time.monotonic() + 5.0
            while m.peek_exit(leader.pid) is None and time.monotonic() < deadline:
                time.sleep(0.01)
            sent: list[int] = []
            real_killpg = os.killpg

            def spy_killpg(pgid: int, sig: int) -> None:
                sent.append(int(sig))
                real_killpg(pgid, sig)

            with mock.patch.object(m, "proc_stat_rows", side_effect=PermissionError(errno.EACCES, "injected /proc denial")), mock.patch.object(
                m.os, "killpg", spy_killpg
            ):
                try:
                    m.stop_owned_group(leader, term_grace_s=0.2, kill_grace_s=0.3)
                except m.GroupDrainUnproven as exc:
                    expect("PermissionError" in str(exc) and "injected /proc denial" in str(exc), f"{exc}")
                else:
                    raise AssertionError("an unreadable scan must never read as a stopped group")
            expect(int(signal.SIGTERM) in sent and int(signal.SIGKILL) in sent, f"TERM and KILL still sent: {sent}")
            expect(_proc_gone(member), "the member was killed despite the /proc error")
            expect(m.peek_exit(leader.pid) is not None, "the leader is left unreaped (pinned)")
            with mock.patch.object(m, "proc_stat_rows", side_effect=OSError(errno.EIO, "injected EIO")):
                expect_raises(m, lambda: m.stop_owned_group(leader, term_grace_s=0.0, kill_grace_s=0.05), "injected EIO")
            expect(m.stop_owned_group(leader, term_grace_s=0.0, kill_grace_s=1.0) is True, "a readable scan proves it empty")
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(leader.pid, signal.SIGKILL)
            if leader.returncode is None:
                leader.wait()


def sc_r6_p1_7_frozen_drain_confirmation(m: Any) -> None:
    """Drainage is only declared on a scan taken with the server group SIGSTOPped and the runtime
    cgroup frozen; a new unreaped zombie child or a non-empty runtime cgroup means 'not proven';
    a freeze that fails keeps every file; the group / cgroup are always thawed."""
    for race in ("unfrozen", "zombie"):
        report, node, _ = run_node_local_scenario(m, descendant=True, scan_race=race)
        cln = report["node_local_cleanup"]
        expect(node.killed == [5555], f"{race}: the descendant hidden from the unfrozen listing must be found and killed: {node.events}")
        expect(cln["descendants_left"] == [5555] and report["verdict"] == "FAIL", f"{race}: it outlived shutdown: {cln}")
        expect(cln["descendants_drained"] is True and report["_test"]["work_left"] == [], f"{race}: {cln}")
        expect(not node.cg_frozen and not node.group_stopped, f"{race}: thawed afterwards")
    report, node, _ = run_node_local_scenario(m)
    cln = report["node_local_cleanup"]
    ev = node.events
    expect(report["verdict"] == "PASS" and cln["descendants_drained"] is True, f"{cln}")
    stop = ev.index(f"killpg:4242:{int(signal.SIGSTOP)}")
    expect(ev[stop + 1 : stop + 4] == ["freeze:1", "proc_table", "cgroup_procs:frozen=1"], f"frozen scan order: {ev[stop:]}")
    expect("freeze:0" in ev[stop:] and f"killpg:4242:{int(signal.SIGCONT)}" in ev[stop:], f"thawed: {ev[stop:]}")
    expect(ev.index("reap_leader") > stop, "the leader is reaped only after the frozen confirmation")
    report, node, _ = run_node_local_scenario(m, cgroup_members=[7777])
    cln = report["node_local_cleanup"]
    expect(cln["descendants_drained"] is False and len(report["_test"]["work_left"]) == 1, f"a populated runtime cgroup is never drained: {cln}")
    expect(len(report["_test_cgroups_left"]) == 1 and report["verdict"] == "FAIL", f"{report['_test_cgroups_left']}")
    report, node, _ = run_node_local_scenario(m, freeze_fails=True)
    cln = report["node_local_cleanup"]
    expect(cln["descendants_drained"] is False and "injected cgroup.freeze" in (cln.get("descendants_error") or ""), f"fail closed: {cln}")
    expect(len(report["_test"]["work_left"]) == 1 and len(report["_test_cgroups_left"]) == 1 and report["verdict"] == "FAIL", f"{report['_test']}")
    expect(not node.group_stopped and "reap_leader" not in node.events, f"group continued, leader kept pinned: {node.events}")


def k_r6_p1_7_real_freeze(m: Any) -> None:
    """The real seams on a real cgroup2 subtree (our own delegated scope; skipped when none is
    writable): freeze reaches `frozen 1`, members are listed recursively, thaw works."""
    try:
        own = "/sys/fs/cgroup" + pathlib.Path("/proc/self/cgroup").read_text(encoding="ascii").strip().split(":", 2)[2]
    except (OSError, IndexError):
        return
    if not os.access(own, os.W_OK) or not os.path.exists(f"{own}/cgroup.procs"):
        return
    try:
        cg = m.create_owned_cgroup(own, f"rk-r6-{os.getpid()}")
    except OSError:
        return
    child = None
    try:
        child = subprocess.Popen(["sleep", "300"])
        try:
            fd = os.open("cgroup.procs", os.O_WRONLY, dir_fd=cg.dir_fd)
            try:
                os.write(fd, str(child.pid).encode())
            finally:
                os.close(fd)
        except OSError:
            return  # migration not permitted here
        m.set_cgroup_frozen(cg, True)
        expect(m.cgroup_procs(cg) == [child.pid], f"members {m.cgroup_procs(cg)}")
        m.set_cgroup_frozen(cg, False)
        child.kill()
        child.wait()
        child = None
        deadline = time.monotonic() + 5
        while m.cgroup_procs(cg) and time.monotonic() < deadline:
            time.sleep(0.01)
        expect(m.remove_owned_cgroup(cg) == (True, None), "a real cgroup2 removal is proven")
    finally:
        if child is not None:
            child.kill()
            child.wait()
        with contextlib.suppress(OSError):
            os.rmdir(cg.name, dir_fd=cg.root_fd)
        cg.close()


def k_r6_p1_7_real_freeze_unit(m: Any) -> None:
    """The real freeze seam writes cgroup.freeze through the pinned fd and returns only once
    cgroup.events reports `frozen 1` (else it fails closed); cgroup_procs walks the subtree."""
    with tempfile.TemporaryDirectory(prefix="rk-r6frz-") as root:
        os.chmod(root, 0o700)
        cg = m.create_owned_cgroup(root, "rkswfs-frz")
        try:
            for name, body in (("cgroup.freeze", "0\n"), ("cgroup.events", "populated 1\nfrozen 0\n"), ("cgroup.procs", "11\n12\n")):
                pathlib.Path(cg.path, name).write_text(body, encoding="ascii")
            os.mkdir(f"{cg.path}/child")
            pathlib.Path(cg.path, "child", "cgroup.procs").write_text("13\n", encoding="ascii")
            expect(m.cgroup_procs(cg) == [11, 12, 13], f"recursive members: {m.cgroup_procs(cg)}")
            expect_raises(m, lambda: m.set_cgroup_frozen(cg, True, timeout_s=0.05), "frozen 1")
            expect(pathlib.Path(cg.path, "cgroup.freeze").read_text(encoding="ascii").startswith("1"), "freeze requested via the pinned fd")
            pathlib.Path(cg.path, "cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="ascii")
            m.set_cgroup_frozen(cg, True, timeout_s=0.05)
            m.set_cgroup_frozen(cg, False)
            expect(pathlib.Path(cg.path, "cgroup.freeze").read_text(encoding="ascii").startswith("0"), "thawed")
            os.unlink(f"{cg.path}/child/cgroup.procs")
            try:
                m.cgroup_procs(cg)
            except OSError:
                pass
            else:
                raise AssertionError("an unreadable child cgroup.procs must fail closed")
        finally:
            cg.close()


def k_r6_p1_8_ancestry(m: Any) -> None:
    """The ancestry walk: every hop causal (child started no earlier than its parent), the walk
    must reach the root, a vanished / recycled hop fails."""
    root = 10
    links = {20: (10, 100), 30: (20, 150), 40: (20, 50), 50: (1, 10), 60: (61, 5), 61: (60, 5)}
    expect(m.ancestry_problem(links.get, 30, 150, root) is None, "a causal chain to the root")
    expect("started after" in (m.ancestry_problem(links.get, 40, 50, root) or ""), "a child older than its parent: recycled parent pid")
    expect(m.ancestry_problem(links.get, 30, 151, root) is not None, "the pinned process changed")
    expect("does not descend" in (m.ancestry_problem(links.get, 50, 10, root) or ""), "not ours")
    expect(m.ancestry_problem(links.get, 60, 5, root) is not None, "a ppid loop never reads as ours")
    expect("gone" in (m.ancestry_problem({30: (20, 150)}.get, 30, 150, root) or ""), "a vanished ancestor")


def sc_r6_p1_8_recycled_intermediate(m: Any) -> None:
    """A /proc snapshot that joins an unrelated process beneath us through a recycled
    intermediate parent pid (or an acausal parent link) never gets that process signalled: its
    ancestry is re-walked from live /proc after the pidfd pins it."""
    for case in ("recycled_parent", "acausal"):
        report, node, _ = run_node_local_scenario(m, descendant=True, ancestry=case)
        cln = report["node_local_cleanup"]
        expect(node.foreign_signals == [], f"{case}: an unrelated process was signalled: {node.foreign_signals} {node.events}")
        expect(5600 in cln["descendants_left"] and report["verdict"] == "FAIL", f"{case}: {cln}")
        expect(cln["descendants_drained"] is True, f"{case}: once the snapshot is fresh it is not ours: {cln}")
    report, node, _ = run_node_local_scenario(m, descendant=True)
    expect(node.killed == [5555] and node.foreign_signals == [], "a verified chain is still signalled")


def _sim_kernfs(m: Any, cg: Any, nlink: int) -> list[Any]:
    """Simulate a Linux 6.12 cgroup2 / kernfs fd: statfs says cgroup2 and the pinned fd's link
    count stays `nlink` (subdirs + 2) even after the cgroup is removed."""
    real_fstat = os.fstat

    def fstat(fd: int) -> Any:
        st = real_fstat(fd)
        if fd == cg.dir_fd:
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, nlink, *tuple(st)[4:10]))
        return st

    return [
        mock.patch.object(m, "fd_fs_magic", lambda fd: m.CGROUP2_SUPER_MAGIC if fd == cg.dir_fd else 0),
        mock.patch.object(m.os, "fstat", fstat),
    ]


def k_r6_p1_4_kernfs_removal(m: Any) -> None:
    """cgroup2 (kernfs) keeps st_nlink == subdirs + 2 on the still-open fd of a removed cgroup:
    removal is then proven by cgroup.procs ENOENT through the pinned fd AND the name no longer
    resolving to the pinned inode -- a renamed-away live cgroup is never certified removed."""
    real_rmdir = os.rmdir

    def kernfs_rmdir(path: Any, *, dir_fd: int | None = None) -> None:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(f"{path}/cgroup.procs", dir_fd=dir_fd)  # kernfs drops the interface files itself
        real_rmdir(path, dir_fd=dir_fd)

    for case in ("removed", "renamed_away", "name_kept"):
        with tempfile.TemporaryDirectory(prefix="rk-r6kfs-") as root:
            os.chmod(root, 0o700)
            cg = m.create_owned_cgroup(root, "rkswfs-kfs")
            try:
                pathlib.Path(cg.path, "cgroup.procs").write_text("", encoding="ascii")
                with contextlib.ExitStack() as st:
                    for pt in _sim_kernfs(m, cg, 2):
                        st.enter_context(pt)
                    if case == "removed":
                        with mock.patch.object(m.os, "rmdir", kernfs_rmdir):
                            res = m.remove_owned_cgroup(cg)
                        expect(res == (True, None) and not os.path.exists(cg.path), f"{case}: nlink 2 after a real removal: {res}")
                    elif case == "renamed_away":
                        def swap_rmdir(path: Any, *, dir_fd: int | None = None) -> None:
                            os.rename(cg.path, f"{root}/moved")  # the live cgroup (with cgroup.procs) moves away
                            os.mkdir(cg.path)
                            kernfs_rmdir(path, dir_fd=dir_fd)  # ... and the decoy under its name is removed

                        with mock.patch.object(m.os, "rmdir", swap_rmdir):
                            res = m.remove_owned_cgroup(cg)
                        expect(res[0] is False and "still linked" in (res[1] or ""), f"{case}: {res}")
                        expect(pathlib.Path(root, "moved", "cgroup.procs").exists(), f"{case}: our cgroup is alive")
                    else:
                        os.unlink(f"{cg.path}/cgroup.procs")  # no interface file, but the name is still ours
                        expect(m.pinned_cgroup_removed(cg, cg.root_fd) is False, f"{case}: the name still is the pinned cgroup")
            finally:
                cg.close()
    with tempfile.TemporaryDirectory(prefix="rk-r6reg-") as root:
        os.chmod(root, 0o700)
        cg = m.create_owned_cgroup(root, "rkswfs-reg")
        try:
            expect(m.fd_fs_magic(cg.dir_fd) != m.CGROUP2_SUPER_MAGIC, "a plain dir is not cgroup2")
            expect(m.remove_owned_cgroup(cg) == (True, None), "regular filesystem: st_nlink == 0 proves it")
        finally:
            cg.close()


def k_r6_p1_9_unlinked_child_never_rmdir(m: Any) -> None:
    """The emptied, pinned child already unlinked and a replacement directory placed at its name
    (also with a recycled inode number): rmdir(name) is never called, the replacement survives,
    cleanup fails. A renamed-away original with a replacement at its name: same."""
    for case in ("unlinked_replaced", "unlinked_ino_reused", "renamed_replaced"):
        with tempfile.TemporaryDirectory(prefix="rk-r6child-") as anchor:
            os.chmod(anchor, 0o700)
            rd, base_fd, mnt = _populated_run_dir(m, anchor)
            target = os.stat(mnt).st_ino
            real_tree, real_stat = m.rmtree_pinned, os.stat
            fired = {"n": 0}

            def tampering_tree(dir_fd: int, dev: int, mnt_id: int) -> None:
                real_tree(dir_fd, dev, mnt_id)
                if os.fstat(dir_fd).st_ino == target and not fired["n"]:
                    fired["n"] += 1
                    if case == "renamed_replaced":
                        os.rename(mnt, pathlib.Path(anchor, "stolen"))
                    else:
                        os.rmdir(mnt)  # someone else removes the emptied original ...
                    os.mkdir(mnt, 0o700)  # ... and places a replacement under its name
                    (mnt / "keep").write_text("k", encoding="utf-8")
                    os.unlink(mnt / "keep")

            def stat_(path: Any, *a: Any, dir_fd: Any = None, follow_symlinks: bool = True) -> Any:
                st = real_stat(path, *a, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
                if case == "unlinked_ino_reused" and fired["n"] and path == mnt.name and dir_fd is not None:
                    return os.stat_result((st.st_mode, target, st.st_dev, *tuple(st)[3:10]))  # inode number recycled
                return st

            rmdirs: list[str] = []
            real_rmdir = os.rmdir

            def spy_rmdir(path: Any, *, dir_fd: int | None = None) -> None:
                rmdirs.append(str(path))
                real_rmdir(path, dir_fd=dir_fd)

            try:
                with mock.patch.object(m, "rmtree_pinned", tampering_tree), mock.patch.object(m.os, "stat", stat_), mock.patch.object(m.os, "rmdir", spy_rmdir):
                    res = m.remove_run_dir(rd, lambda: b"", lambda _mp: None)
                expect(fired["n"] == 1, f"{case}: tamper hook ran")
                expect(res["removed"] is False and res["error"], f"{case}: {res}")
                expect(mnt.is_dir(), f"{case}: the replacement directory must never be removed: {rmdirs}")
                expect(mnt.name not in rmdirs, f"{case}: rmdir(name) must never be called on a replacement: {rmdirs}")
            finally:
                rd.close_dir()
                os.close(base_fd)


def k_r6_p1_10_restart_status_unique(m: Any) -> None:
    """Exactly one status entry per container name: duplicates are rejected by the Pod schema
    (containerStatuses and initContainerStatuses) and by the reader."""
    def pod(cs: list[Any], init: list[Any] | None = None) -> dict[str, Any]:
        st: dict[str, Any] = {"phase": "Running", "containerStatuses": cs}
        if init is not None:
            st["initContainerStatuses"] = init
        return {"metadata": {"name": "c", "namespace": "ns"}, "spec": {}, "status": st}

    dup = [{"name": "csi-provisioner", "restartCount": 0}, {"name": "csi-provisioner", "restartCount": 3}]
    expect("duplicate" in (m._schema_pod(pod(dup)) or ""), f"{m._schema_pod(pod(dup))}")
    expect_raises(m, lambda: m.list_envelope({"items": [pod(dup)]}, "CSI controller Pods", "Pod"), "duplicate")
    expect_raises(m, lambda: m.container_restarts(pod(dup), "csi-provisioner"), "2 status entries")
    expect_raises(m, lambda: m.container_restarts(pod([{"name": "x", "restartCount": 0}]), "csi-provisioner"), "no status")
    init_dup = [{"name": "init", "restartCount": 0}, {"name": "init", "restartCount": 1}]
    expect("initContainerStatuses" in (m._schema_pod(pod([], init_dup)) or ""), "init statuses are checked too")
    expect(m._schema_pod(pod([], [{"name": "init"}])) is not None, "init statuses need a restartCount")
    expect(m._schema_pod(pod([], {"name": "init"})) is not None, "a non-list initContainerStatuses")
    ok = [{"name": "csi-provisioner", "restartCount": 3}, {"name": "csi-attacher", "restartCount": 0}]
    expect(m._schema_pod(pod(ok, [{"name": "init", "restartCount": 0}])) is None and m.container_restarts(pod(ok), "csi-provisioner") == 3, "unique: accepted")


def sc_r6_p1_10_duplicate_restart_status_fails(m: Any) -> None:
    """Two csi-provisioner statuses (restartCount 0 and 3) never earn gate credit."""
    report, _ = run_scenario(m, duplicate_restart_status=True)
    expect(report["verdict"] == "FAIL" and report["passed"] is False and report["counts_for_gate"] is False, f"{report['verdict_reasons']}")
    expect(report["criteria"]["leader_election_stable"]["ok"] is False, f"{report['criteria']['leader_election_stable']}")



# ---------------------------------------------------------------------------
# Unit tests
# ---------------------------------------------------------------------------


def _bind(fn: Callable[[Any], None]) -> Callable[[unittest.TestCase], None]:
    def test(self: unittest.TestCase) -> None:
        fn(mod)

    test.__doc__ = fn.__doc__
    return test


class TestScenarios(unittest.TestCase):
    """End-to-end gate flow against the fake cluster."""

    test_happy_path_passes_counts_and_cleans_up = _bind(sc_happy)
    test_identity_partial_match_is_refused = _bind(sc_identity_partial)
    test_identity_control_refused_without_flag = _bind(sc_identity_control_refused)
    test_identity_control_allowed_never_counts = _bind(sc_identity_control_allowed)
    test_p1_1_allow_control_on_rustkube_never_counts = _bind(sc_allow_control_on_rustkube)
    test_csinode_wrong_node_id = _bind(sc_csinode_bad_nodeid)
    test_csinode_missing_registration = _bind(sc_csinode_missing)
    test_payload_sha256_mismatch_detected = _bind(sc_payload_mismatch)
    test_p1_2_non_fuse_data_mount_fails = _bind(sc_not_fuse_backed)
    test_p1_2_filer_missing_payload_fails = _bind(sc_filer_missing_payload)
    test_p1_2_reader_other_source_fails = _bind(sc_reader_other_source)
    test_p1_2_volume_attachment_never_detached_fails = _bind(sc_not_detached)
    test_p1_2_volume_attachment_never_attached_fails = _bind(sc_never_attached)
    test_p1_2_host_publish_mount_lingers_fails = _bind(sc_host_mount_lingers)
    test_p1_3_expansion_failure_detected = _bind(sc_expand_disabled)
    test_p1_3_pvc_status_not_grown_fails = _bind(sc_expand_pvc_status_stuck)
    test_p1_3_initial_capacity_already_large_fails = _bind(sc_initial_already_large)
    test_p1_3_pv_replaced_during_expansion_fails = _bind(sc_pv_replaced_during_expansion)
    test_p1_3_resize_patch_preconditions_and_retry = _bind(sc_resize_patch_preconditions)
    test_lease_holder_change_detected = _bind(sc_lease_holder_flip)
    test_lease_transition_detected = _bind(sc_lease_transitions)
    test_lease_recreated_detected = _bind(sc_lease_recreated)
    test_provisioner_restart_detected = _bind(sc_provisioner_restart)
    test_p1_4_lease_expired_mid_window = _bind(sc_lease_expired_mid_window)
    test_p1_4_lease_renew_slower_than_duration = _bind(sc_lease_renew_slower_than_duration)
    test_p1_4_lease_without_duration = _bind(sc_lease_no_duration)
    test_pv_not_reclaimed_detected_and_cleaned = _bind(sc_pv_not_reclaimed)
    test_p1_5_filer_data_retained_fails = _bind(sc_filer_data_retained)
    test_p1_5_filer_unreachable_at_reclaim_fails = _bind(sc_filer_unreachable_at_reclaim)
    test_p1_5_filer_dir_retained_fails = _bind(sc_filer_dir_retained)
    test_foreign_csidriver_never_touched = _bind(sc_foreign_csidriver)
    test_p1_6_foreign_storageclass_refused = _bind(sc_foreign_storageclass)
    test_p1_6_foreign_pv_refused = _bind(sc_foreign_pv)
    test_p1_6_foreign_pvc_refused = _bind(sc_foreign_pvc)
    test_p1_6_foreign_volumeattachment_refused = _bind(sc_foreign_volumeattachment)
    test_p1_6_unrelated_storage_allowed = _bind(sc_unrelated_storage_ok)
    test_foreign_namespace_never_touched = _bind(sc_foreign_namespace)
    test_foreign_swapped_storageclass_never_deleted = _bind(sc_foreign_swap_storageclass)
    test_relabelled_storageclass_never_deleted = _bind(sc_relabel_storageclass)
    test_p1_7_replaced_pvc_never_patched_or_deleted = _bind(sc_replaced_pvc_never_patched_or_deleted)
    test_p1_7_replaced_pod_never_deleted = _bind(sc_replaced_pod_never_deleted)
    test_p1_7_replaced_pvc_before_reclaim_survives = _bind(sc_replaced_pvc_before_reclaim)
    test_p1_7_foreign_retain_pv_never_deleted = _bind(sc_foreign_retain_pv_never_deleted)
    test_p1_8_unbound_pv_found_and_cleaned = _bind(sc_unbound_pv_cleaned)
    test_p1_8_withheld_unbound_pv_unclean = _bind(sc_unbound_pv_withheld_is_unclean)
    test_p1_9_teardown_retries_transient_errors = _bind(sc_teardown_retries_transient)
    test_p1_9_teardown_continues_after_failure = _bind(sc_teardown_continues_after_failure)
    test_p1_10_sigterm_runs_teardown_and_fails = _bind(sc_sigterm_mid_run)
    test_p1_10_signal_during_teardown_is_shielded = _bind(sc_signal_during_teardown_is_shielded)
    test_writer_failure_detected = _bind(sc_writer_fail)
    test_r2_p1_6_interrupted_creates_reconciled = _bind(sc_r2_p1_6_interrupted_creates_reconciled)
    test_r2_p1_7_pvc_adoption_gated = _bind(sc_r2_p1_7_pvc_adoption_gated)
    test_r2_p1_8_late_pv_after_namespace_delete = _bind(sc_r2_p1_8_late_pv_after_namespace_delete)
    test_r2_p1_9_va_disappearance = _bind(sc_r2_p1_9_va_disappearance)
    test_r2_p1_10_timeout_expired_retried = _bind(sc_r2_p1_10_timeout_expired_retried)
    test_r2_p1_12_kubeconfig_without_host_mounts_never_counts = _bind(sc_r2_p1_12_kubeconfig_without_host_mounts_never_counts)
    test_r2_p1_13_lease_slow_creep = _bind(sc_r2_p1_13_lease_slow_creep)
    test_r2_p1_14_filer_sentinel_continuity = _bind(sc_r2_p1_14_filer_sentinel_continuity)
    test_r3_p1_1_payload_lost_before_reclaim = _bind(sc_r3_p1_1_payload_lost_before_reclaim)
    test_r3_p1_2_preflight_malformed_lists = _bind(sc_r3_p1_2_preflight_malformed_lists)
    test_r3_p1_2_teardown_malformed_lists = _bind(sc_r3_p1_2_teardown_malformed_lists)
    test_r4_p1_3_gate_signal_at_every_line = _bind(sc_r4_p1_3_gate_signal_at_every_line)
    test_r4_p1_7_metadata_only_items = _bind(sc_r4_p1_7_metadata_only_items)
    test_r5_p1_8_missing_restart_count_fails = _bind(sc_r5_p1_8_missing_restart_count_fails)
    test_r6_p1_10_duplicate_restart_status_fails = _bind(sc_r6_p1_10_duplicate_restart_status_fails)


class TestNodeLocal(unittest.TestCase):
    test_p1_16_happy_path_finalizes_after_cleanup = _bind(sc_node_local_happy)
    test_p1_11_12_13_server_cmd_and_layout = _bind(k_node_local_layout)
    test_p1_11_early_exit_detected_immediately = _bind(sc_node_local_early_exit)
    test_p1_16_forced_kill_revokes_verdict = _bind(sc_node_local_forced_kill)
    test_p1_16_nonzero_exit_revokes_verdict = _bind(sc_node_local_nonzero_exit)
    test_p1_16_surviving_descendant_revokes_verdict = _bind(sc_node_local_descendant)
    test_p1_16_populated_cgroup_revokes_verdict = _bind(sc_node_local_cgroup_populated)
    test_p1_15_owned_submount_detached_then_removed = _bind(sc_node_local_mount_detached)
    test_p1_15_stuck_mount_refuses_rmtree = _bind(sc_node_local_mount_stuck)
    test_p1_10_node_local_sigterm = _bind(sc_node_local_sigterm)
    test_p1_14_trusted_dirs = _bind(k_trusted_dirs)
    test_p1_14_run_dir_identity = _bind(k_run_dir_identity)
    test_p1_16_descendant_scan = _bind(k_descendants)
    test_r2_p1_1_unix_socket_limit = _bind(k_r2_p1_1_unix_socket_limit)
    test_r2_p1_2_canonical_paths = _bind(k_r2_p1_2_canonical_paths)
    test_r2_p1_3_group_writable_ancestor = _bind(k_r2_p1_3_group_writable_ancestor)
    test_r2_p1_3_run_dir_lstat_and_mnt_id = _bind(k_r2_p1_3_run_dir_lstat_and_mnt_id)
    test_r2_p1_4_pinned_cgroup = _bind(k_r2_p1_4_pinned_cgroup)
    test_r3_p1_3_node_local_group_drain = _bind(k_r3_p1_3_node_local_group_drain)
    test_r3_p1_3_undrained_keeps_files = _bind(sc_r3_p1_3_undrained_keeps_files)
    test_r3_p1_4_signal_during_node_ownership = _bind(sc_r3_p1_4_signal_during_node_ownership)
    test_r3_p1_5_rmtree_confined = _bind(k_r3_p1_5_rmtree_confined)
    test_r4_p1_1_node_local_leader_unreaped = _bind(sc_r4_p1_1_node_local_leader_unreaped)
    test_r4_p1_3_node_local_signal_at_every_line = _bind(sc_r4_p1_3_node_local_signal_at_every_line)
    test_r4_p1_4_populated_cgroup_keeps_run_dir = _bind(sc_r4_p1_4_populated_cgroup_keeps_run_dir)
    test_r4_p1_4_run_dir_requires_both = _bind(k_r4_p1_4_run_dir_requires_both)
    test_r4_p1_5_rmtree_mount_id = _bind(k_r4_p1_5_rmtree_mount_id)
    test_r4_p1_5_real_bind_mount = _bind(k_r4_p1_5_real_bind_mount)
    test_r4_p1_6_rmdir_swap_detected = _bind(k_r4_p1_6_rmdir_swap_detected)
    test_r5_p1_3_readiness_never_reaps = _bind(sc_r5_p1_3_readiness_never_reaps)
    test_r5_p1_5_pidfd_reverified = _bind(sc_r5_p1_5_pidfd_reverified)
    test_r5_p1_5_real_pidfd = _bind(k_r5_p1_5_real_pidfd)
    test_r5_p1_6_cgroup_removal_pinned = _bind(sc_r5_p1_6_cgroup_removal_pinned)
    test_r5_p1_7_child_swap = _bind(k_r5_p1_7_child_swap)
    test_r6_p1_4_kernfs_removal = _bind(k_r6_p1_4_kernfs_removal)
    test_r6_p1_7_frozen_drain_confirmation = _bind(sc_r6_p1_7_frozen_drain_confirmation)
    test_r6_p1_7_real_freeze = _bind(k_r6_p1_7_real_freeze)
    test_r6_p1_7_real_freeze_unit = _bind(k_r6_p1_7_real_freeze_unit)
    test_r6_p1_8_ancestry = _bind(k_r6_p1_8_ancestry)
    test_r6_p1_8_recycled_intermediate = _bind(sc_r6_p1_8_recycled_intermediate)
    test_r6_p1_9_unlinked_child_never_rmdir = _bind(k_r6_p1_9_unlinked_child_never_rmdir)


class TestUnits(unittest.TestCase):
    test_identity = _bind(k_identity_control_flag)
    test_finalize_forged_identity = _bind(k_finalize_forged_identity)
    test_csinode_registration = _bind(k_csinode_duplicate)
    test_payload_report = _bind(k_payload_size)
    test_pod_csi_mount = _bind(k_pod_csi_mount)
    test_filer_probe = _bind(k_filer_probe)
    test_volume_attachments = _bind(k_volume_attachments)
    test_expansion = _bind(k_expansion)
    test_pv_reclaim_codes = _bind(k_pv_reclaim_codes)
    test_backing_dir = _bind(k_backing_dir)
    test_owned_by_run = _bind(k_owned_by_run)
    test_pv_owned_by_run = _bind(k_pv_owned_by_run)
    test_ledger_record = _bind(k_ledger_record)
    test_delete_uid_precondition = _bind(k_delete_precondition)
    test_kubectl_error_classification = _bind(k_kubectl_classify)
    test_with_retries = _bind(k_with_retries)
    test_lease_window = _bind(k_lease_window)
    test_pod_completion = _bind(k_pod_completion)
    test_pvc_bound = _bind(k_pvc_bound)
    test_mountinfo_parse = _bind(k_mountinfo_parse)
    test_main_installs_signal_handlers = _bind(k_main_installs_signals)
    test_cli_node_local = _bind(k_cli_node_local)
    test_r2_p1_5_probe_private_tmpdir = _bind(k_r2_p1_5_probe_private_tmpdir)
    test_r2_p1_11_strict_teardown_deadline = _bind(k_r2_p1_11_strict_teardown_deadline)
    test_r3_p1_2_list_envelope = _bind(k_r3_p1_2_list_envelope)
    test_r3_p1_3_kubectl_process_group = _bind(k_r3_p1_3_kubectl_process_group)
    test_r3_p1_4_ledger_transfer = _bind(k_r3_p1_4_ledger_transfer)
    test_r3_p1_6_publish_atomic = _bind(k_r3_p1_6_publish_atomic)
    test_r3_p1_7_main_finalization_signals = _bind(k_r3_p1_7_main_finalization_signals)
    test_r3_p1_7_cli_exit_matches_published = _bind(k_r3_p1_7_cli_exit_matches_published)
    test_r3_p1_8_leak_scanner_self_test = _bind(k_r3_p1_8_leak_scanner_self_test)
    test_r4_p1_1_kubectl_leader_unreaped = _bind(k_r4_p1_1_kubectl_leader_unreaped)
    test_r4_p1_2_kubectl_signal_after_drain = _bind(k_r4_p1_2_kubectl_signal_after_drain)
    test_r4_p1_7_item_schemas = _bind(k_r4_p1_7_item_schemas)
    test_r4_p1_8_publication_boundary = _bind(k_r4_p1_8_publication_boundary)
    test_r4_p1_9_publication_errors = _bind(k_r4_p1_9_publication_errors)
    test_r5_p1_1_single_verdict = _bind(k_r5_p1_1_single_verdict)
    test_r5_p1_2_retraction_pinned = _bind(k_r5_p1_2_retraction_pinned)
    test_r5_p1_4_frozen_group_scan = _bind(k_r5_p1_4_frozen_group_scan)
    test_r5_p1_4_proc_errors_fail_closed = _bind(k_r5_p1_4_proc_errors_fail_closed)
    test_r5_p1_8_restart_count = _bind(k_r5_p1_8_restart_count)
    test_r6_p1_1_recovery_always_reported = _bind(k_r6_p1_1_recovery_always_reported)
    test_r6_p1_2_publication_lock = _bind(k_r6_p1_2_publication_lock)
    test_r6_p1_3_cutoff_unit = _bind(k_r6_p1_3_cutoff_unit)
    test_r6_p1_5_zombie_main_thread = _bind(k_r6_p1_5_zombie_main_thread)
    test_r6_p1_6_scan_error_escalates = _bind(k_r6_p1_6_scan_error_escalates)
    test_r6_p1_10_restart_status_unique = _bind(k_r6_p1_10_restart_status_unique)

    def test_quantities(self) -> None:
        self.assertEqual(mod.parse_quantity("1Gi"), 1 << 30)
        self.assertEqual(mod.parse_quantity("2G"), 2 * 10**9)
        self.assertEqual(mod.parse_quantity("1073741824"), 1 << 30)
        for bad in ("", "1.5Gi", "-1Gi", "1Xi", None):
            with self.assertRaises(mod.VerificationError):
                mod.parse_quantity(bad)

    def test_run_names_and_token(self) -> None:
        n = mod.run_names(TOKEN)
        self.assertEqual(n.namespace, f"rk-swfs-csi-{TOKEN}")
        self.assertTrue(n.storage_class.startswith(f"swfs-{TOKEN}"))
        self.assertRegex(mod.new_run_token(), r"^[0-9a-f]{10}$")
        self.assertNotEqual(mod.new_run_token(), mod.new_run_token())
        for bad in ("", "ABCDEF0123", "0123", "0123456789a", "../../etc"):
            with self.assertRaises(mod.VerificationError):
                mod.run_names(bad)

    def test_object_paths(self) -> None:
        self.assertEqual(mod.object_path("CSIDriver", "d"), "/apis/storage.k8s.io/v1/csidrivers/d")
        self.assertEqual(mod.object_path("Lease", "l", "ns"), "/apis/coordination.k8s.io/v1/namespaces/ns/leases/l")
        self.assertEqual(mod.object_path("Namespace", "ns"), "/api/v1/namespaces/ns")
        for kind, name, ns in (("Pod", "p", None), ("Bogus", "x", None), ("CSIDriver", "a/b", None), ("Pod", "p", "a/b")):
            with self.assertRaises(mod.VerificationError):
                mod.object_path(kind, name, ns)

    def test_cli_validation(self) -> None:
        make_args(mod)
        bad_argvs = (
            ["--kubeconfig", "k", "--payload-bytes", "0"],
            ["--kubeconfig", "k", "--payload-bytes", str(600 * 1024)],
            ["--kubeconfig", "k", "--pvc-size", "2Gi", "--resize-to", "1Gi"],
            ["--kubeconfig", "k", "--lease-window-s", "1"],
            ["--kubeconfig", "k", "--kubelet-root-dir", "relative"],
            ["--kubeconfig", "k", "--kubelet-root-dir", "/"],
            ["--kubeconfig", "k", "--run-token", "BAD"],
            ["--node-local"],
            ["--node-local", "--bin-dir", "/b"],
            ["--node-local", "--bin-dir", "/b", "--cni-bin-dir", "/c", "--allow-control"],
            ["--node-local", "--bin-dir", "/b", "--cni-bin-dir", "/c", "--work-dir", "/"],
        )
        for argv in bad_argvs:
            with self.subTest(argv=argv), self.assertRaises(mod.VerificationError):
                mod.validate_cli_args(mod.parse_args(argv))
        with mock.patch("sys.stderr"), self.assertRaises(SystemExit):
            mod.parse_args(["--kubeconfig", "k", "--node-local"])
        ok = mod.parse_args(["--node-local", "--bin-dir", "/b", "--cni-bin-dir", "/c"])
        mod.validate_cli_args(ok)

    def test_wait_until_times_out_without_real_sleep(self) -> None:
        clock = FakeClock()
        calls = []
        with self.assertRaises(mod.VerificationError) as cm:
            mod.wait_until("never", 10.0, 1.0, lambda: calls.append(1), clock, clock.sleep)
        self.assertIn("timed out", str(cm.exception))
        self.assertGreaterEqual(len(calls), 10)
        with self.assertRaises(mod.OwnershipError):
            mod.wait_until("own", 10.0, 1.0, lambda: (_ for _ in ()).throw(mod.OwnershipError("x")), clock, clock.sleep)
        t0 = clock.t
        with self.assertRaises(mod.FatalError):
            mod.wait_until("fatal", 10.0, 1.0, lambda: (_ for _ in ()).throw(mod.FatalError("x")), clock, clock.sleep)
        self.assertEqual(clock.t, t0, "a fatal error must not wait")


class TestPinsAndManifests(unittest.TestCase):
    def setUp(self) -> None:
        self.versions = mod.load_versions()
        self.names = mod.run_names(TOKEN)
        self.layout = mod.kubelet_layout("/var/lib/kubelet", rustkube_csi_root=False)

    def _all_objects(self) -> list[dict[str, Any]]:
        cluster, nsd = mod.build_rbac(self.names)
        objs = [mod.build_namespace(self.names), *mod.build_backend_services(self.names)]
        objs += mod.build_backend_deployments(self.names, self.versions, "10.96.0.10")
        objs += cluster + nsd + [mod.build_csidriver(self.names), mod.build_storage_class(self.names)]
        objs += mod.build_csi_workloads(self.names, self.versions, "10.96.0.11:8888", self.layout)
        objs += [mod.build_pvc(self.names, "1Gi"), mod.build_payload_configmap(self.names, b"x")]
        objs += [mod.build_payload_pod(self.names, self.versions, r) for r in ("writer", "reader")]
        objs += [mod.build_filer_probe_pod(self.names, self.versions, "swfs-filer-probe-1", ["http://10.96.0.11:8888/buckets/x/"])]
        objs += [mod.build_filer_write_pod(self.names, self.versions, "swfs-filer-write-1", "10.96.0.11:8888", "/rk-swfs-sentinel-0123456789/sentinel.bin", "deadbeef")]
        return objs

    def test_versions_pins_are_upstream_and_digest_pinned(self) -> None:
        for key, repo in mod.UPSTREAM_REPOS.items():
            ref = mod.image_ref(self.versions, key)
            self.assertTrue(ref.startswith(repo + ":"), ref)
            self.assertRegex(ref, r"@sha256:[0-9a-f]{64}$")
        self.assertEqual(self.versions["images"]["csi_plugin"]["tag"], "v1.4.40")
        self.assertEqual(self.versions["upstream"]["seaweedfs_csi_driver"]["helm_chart_version"], "0.2.47")

    def test_versions_rejects_tampering(self) -> None:
        raw = json.loads(mod.VERSIONS_PATH.read_text(encoding="utf-8"))
        tampers = []
        t = copy.deepcopy(raw)
        t["images"]["csi_plugin"]["repository"] = "docker.io/evil/seaweedfs-csi-driver"
        tampers.append(t)
        t = copy.deepcopy(raw)
        t["images"]["seaweedfs"]["digest"] = "sha256:abc"
        tampers.append(t)
        t = copy.deepcopy(raw)
        t["images"]["mount_service"]["tag"] = "v1.4.39"
        tampers.append(t)
        t = copy.deepcopy(raw)
        del t["images"]["busybox"]
        tampers.append(t)
        t = copy.deepcopy(raw)
        t["images"]["csi_provisioner"]["repository"] = "registry.k8s.io/sig-storage/csi-provisioner-fork"
        tampers.append(t)
        with tempfile.TemporaryDirectory(prefix="rk-swfs-unit-") as td:
            path = pathlib.Path(td) / "versions.json"
            for i, bad in enumerate(tampers):
                path.write_text(json.dumps(bad), encoding="utf-8")
                with self.subTest(i=i), self.assertRaises(mod.VerificationError):
                    mod.load_versions(path)

    def test_manifests_only_use_pinned_images(self) -> None:
        pinned = {mod.image_ref(self.versions, k) for k in mod.UPSTREAM_REPOS}
        seen = set()
        for obj in self._all_objects():
            for img in re.findall(r'"image": "([^"]+)"', json.dumps(obj)):
                seen.add(img)
                self.assertIn(img, pinned)
        self.assertEqual(seen, pinned)

    def test_every_object_is_labelled_and_scoped(self) -> None:
        for obj in self._all_objects():
            meta = obj["metadata"]
            with self.subTest(kind=obj["kind"], name=meta["name"]):
                self.assertTrue(mod.owned_by_run({"metadata": {**meta, "uid": "u"}}, TOKEN, "u"))
                if mod.is_cluster_scoped(obj["kind"]):
                    self.assertTrue(
                        meta["name"] == self.names.namespace
                        or meta["name"].startswith(self.names.release + "-")
                        or meta["name"] == mod.DRIVER_NAME,
                        meta["name"],
                    )
                else:
                    self.assertEqual(meta["namespace"], self.names.namespace)

    def test_rbac_and_leader_election_stay_in_run_namespace(self) -> None:
        cluster, nsd = mod.build_rbac(self.names)
        for obj in cluster + nsd:
            for subj in obj.get("subjects", []):
                self.assertEqual(subj["namespace"], self.names.namespace)
                self.assertTrue(subj["name"].startswith(self.names.release + "-"))
        ctrl = mod.build_csi_workloads(self.names, self.versions, "f:8888", self.layout)[0]
        args = [a for c in ctrl["spec"]["template"]["spec"]["containers"] for a in c.get("args", [])]
        self.assertEqual(args.count(f"--leader-election-namespace={self.names.namespace}"), 3)
        self.assertIn("--attacher=true", args)

    def test_node_plugin_matches_upstream_chart_shape(self) -> None:
        _, node, mount = mod.build_csi_workloads(self.names, self.versions, "f:8888", self.layout)
        spec = node["spec"]["template"]["spec"]
        self.assertTrue(spec["hostPID"])
        plugin = spec["containers"][0]
        self.assertTrue(plugin["securityContext"]["privileged"])
        self.assertIn("--nodeid=$(NODE_ID)", plugin["args"])
        env = {e["name"]: e for e in plugin["env"]}
        self.assertEqual(env["NODE_ID"]["valueFrom"]["fieldRef"]["fieldPath"], "spec.nodeName")
        reg = spec["containers"][1]
        reg_env = {e["name"]: e.get("value") for e in reg["env"]}
        self.assertEqual(reg_env["DRIVER_REG_SOCK_PATH"], "/var/lib/kubelet/plugins/seaweedfs-csi-driver/csi.sock")
        bidir = [vm for vm in plugin["volumeMounts"] if vm.get("mountPropagation") == "Bidirectional"]
        self.assertEqual({vm["mountPath"] for vm in bidir}, {"/var/lib/kubelet/plugins", "/var/lib/kubelet/pods"})
        self.assertEqual(mount["spec"]["updateStrategy"], {"type": "OnDelete"})
        hostpaths = [v["hostPath"]["path"] for v in spec["volumes"] if "hostPath" in v]
        for hp in hostpaths:
            self.assertTrue(hp.startswith("/var/lib/kubelet/") or hp in ("/dev", mod.MOUNT_SOCKET_DIR), hp)

    def test_rustkube_csi_root_shared_bidirectionally(self) -> None:
        layout = mod.kubelet_layout("/srv/rk/kubelet", rustkube_csi_root=True)
        _, node, mount = mod.build_csi_workloads(self.names, self.versions, "f:8888", layout)
        for ds in (node, mount):
            c = ds["spec"]["template"]["spec"]["containers"][0]
            bidir = {vm["mountPath"] for vm in c["volumeMounts"] if vm.get("mountPropagation") == "Bidirectional"}
            self.assertEqual(bidir, {"/srv/rk/kubelet/plugins", "/srv/rk/kubelet/pods", "/srv/rk/kubelet/csi"})

    def test_reader_pod_cannot_see_payload_source(self) -> None:
        reader = mod.build_payload_pod(self.names, self.versions, "reader")
        self.assertEqual([v["name"] for v in reader["spec"]["volumes"]], ["data"])
        writer = mod.build_payload_pod(self.names, self.versions, "writer")
        self.assertIn("payload", [v["name"] for v in writer["spec"]["volumes"]])
        script = writer["spec"]["containers"][0]["command"][2]
        self.assertIn("/proc/self/mountinfo", script)
        self.assertIn(mod.READY_MARKER, script)
        with self.assertRaises(mod.VerificationError):
            mod.build_payload_pod(self.names, self.versions, "other")

    def test_seaweedfs_args_use_pod_ip_and_service_ips(self) -> None:
        deps = mod.build_backend_deployments(self.names, self.versions, "10.96.0.10")
        by = {d["metadata"]["name"].rsplit("-", 1)[1]: d["spec"]["template"]["spec"]["containers"][0]["args"] for d in deps}
        self.assertIn("-peers=none", by["master"])
        self.assertIn("-master=10.96.0.10:9333", by["volume"])
        self.assertIn("-master=10.96.0.10:9333", by["filer"])
        for a in by.values():
            self.assertIn("-ip=$(POD_IP)", a)

    def test_pod_scripts_parse_under_sh(self) -> None:
        for obj in self._all_objects():
            if obj["kind"] != "Pod":
                continue
            script = obj["spec"]["containers"][0]["command"][2]
            proc = subprocess.run(["sh", "-n", "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"{obj['metadata']['name']}: {proc.stderr}")

    def test_filer_probe_script_end_to_end(self) -> None:
        """Run the real probe script with a stub wget (no network, private TMPDIR)."""
        self.assertNotIn("/tmp/b", mod.FILER_PROBE_SCRIPT)
        self.assertNotIn("/tmp/h", mod.FILER_PROBE_SCRIPT)
        self.assertNotIn("/tmp/b", mod.FILER_WRITE_SCRIPT)
        self.assertNotIn("/tmp/h", mod.FILER_WRITE_SCRIPT)
        with tempfile.TemporaryDirectory(prefix="rk-swfs-probe-") as td:
            scratch_root = pathlib.Path(td, "scratch")
            scratch_root.mkdir()
            stub = pathlib.Path(td, "wget")
            stub.write_text(
                "#!/bin/sh\n"
                'out=""; for a in "$@"; do case "$prev" in -O) out="$a";; esac; prev="$a"; u="$a"; done\n'
                'case "$out" in /tmp/b|/tmp/h) echo "hardcoded /tmp path used: $out" >&2; exit 99;; esac\n'
                'case "$u" in *present*) printf abc > "$out"; echo "  HTTP/1.1 200 OK" >&2; exit 0;; '
                '*) echo "wget: server returned error: HTTP/1.1 404 Not Found" >&2; exit 1;; esac\n',
                encoding="utf-8",
            )
            stub.chmod(0o755)
            env = dict(
                os.environ,
                PATH=f"{td}:{os.environ.get('PATH', '')}",
                TMPDIR=str(scratch_root),
                RK_SWFS_FILER_URLS="http://f/present http://f/gone/",
            )
            proc = subprocess.run(["sh", "-c", mod.FILER_PROBE_SCRIPT], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(list(scratch_root.iterdir()), [], "probe trap must remove its private mktemp dir")
            res = mod.parse_filer_probe(proc.stdout, 2)
            mod.evaluate_filer_present(res[0], hashlib.sha256(b"abc").hexdigest(), 3)
            mod.evaluate_filer_absent(res[1], "dir")

    def test_payload_report_script_end_to_end(self) -> None:
        """The REPORT_SNIPPET awk filter picks the /data line out of real mountinfo text."""
        with tempfile.TemporaryDirectory(prefix="rk-swfs-mi-") as td:
            data = pathlib.Path(td, "data")
            data.mkdir()
            (data / mod.PAYLOAD_FILE).write_bytes(b"xyz")
            mi = pathlib.Path(td, "mountinfo")
            mi.write_text("1 0 0:1 / / rw - btrfs /dev/x rw\n2 1 0:2 / /data rw - fuse.seaweedfs f:8888:/buckets/v rw\n", encoding="utf-8")
            script = mod.REPORT_SNIPPET.replace("/data/", f"{data}/").replace("/proc/self/mountinfo", str(mi))
            proc = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(mod.verify_payload(hashlib.sha256(b"xyz").hexdigest(), 3, proc.stdout, "w")["size"], 3)
            self.assertEqual(mod.check_pod_csi_mount(proc.stdout, "w")["source"], "f:8888:/buckets/v")


class TestHygiene(unittest.TestCase):
    def test_no_markdown_in_tool_dir(self) -> None:
        self.assertEqual(sorted(p.name for p in TOOLS_DIR.iterdir() if p.suffix.lower() == ".md"), [])

    def test_no_hardcoded_hosts_or_secrets(self) -> None:
        """Every file under tools/seaweedfs-csi, recursively and of any type (this test file
        included), is UTF-8 text free of homelab host names / IPv4 + IPv6 addresses and secret
        markers, by generic pattern only."""
        names = {str(p.relative_to(TOOLS_DIR)) for p in tool_text_files(TOOLS_DIR)}
        self.assertTrue({"test_seaweedfs_csi.py", "test_unit.py", "run.sh", "versions.json"} <= names, names)
        self.assertEqual(scan_tree(TOOLS_DIR), {})

    def test_run_sh_syntax(self) -> None:
        proc = subprocess.run(["bash", "-n", str(TOOLS_DIR / "run.sh")], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)


# ---------------------------------------------------------------------------
# Mutation checks
# ---------------------------------------------------------------------------

# (name, original snippet, mutated snippet, kill check)
MUTATIONS: list[tuple[str, str, str, Callable[[Any], None]]] = [
    # --- identity / verdict ---------------------------------------------------
    ("identity_any_field", "is_rustkube = all(", "is_rustkube = any(", sc_identity_partial),
    ("finalize_ignores_target", '        and identity.get("target") == "rustkube"\n', "", k_finalize_forged_identity),
    # P1-1: --allow-control never counts, even on RustKube.
    ("p1_1_allow_control_counts", '"counts_for_gate": False, "allow_control": True,', '"counts_for_gate": True, "allow_control": True,', k_identity_control_flag),
    ("p1_1_allow_control_only_for_control", "    if allow_control:\n        # --allow-control", "    if allow_control and not is_rustkube:\n        # --allow-control", sc_allow_control_on_rustkube),
    ("p1_1_finalize_ignores_allow_control", '        and not identity.get("allow_control")\n        and not report.get("allow_control")\n', "", k_finalize_forged_identity),
    # --- registration / payload --------------------------------------------------
    ("csinode_nodeid_unchecked", "check(node_id == node_name,", "check(True or node_id == node_name,", sc_csinode_bad_nodeid),
    ("csinode_count_unchecked", "check(len(matches) == 1,", "check(len(matches) >= 1,", k_csinode_duplicate),
    ("payload_sha_unchecked", 'if got["sha256"] != expected_sha256:', "if False:", sc_payload_mismatch),
    ("payload_size_unchecked", 'if got["size"] != expected_size:', "if False:", k_payload_size),
    ("failed_pod_counts_as_success", '    if phase == "Failed":\n        return "failed"', '    if phase == "Failed":\n        return "succeeded"', k_pod_completion),
    ("holding_pod_exit_ignored", 'if phase in ("Failed", "Succeeded") or "terminated" in state:', "if False:", k_pod_completion),
    # P1-2: real CSI backing, independent filer read, unpublish evidence.
    ("p1_2_fstype_unchecked", "        e.fstype == CSI_FUSE_FSTYPE,", "        True,", sc_not_fuse_backed),
    ("p1_2_filer_status_unchecked", '        result.get("http") == 200 and result.get("rc") == 0,', "        True,", sc_filer_missing_payload),
    ("p1_2_filer_probe_skipped", "filer_seen = evaluate_filer_present(filer_probe([payload_url])[0], want_sha, len(payload))", 'filer_seen = {"http": 200}', sc_filer_missing_payload),
    ("p1_2_reader_source_unchecked", 'reader["mount"]["source"] == writer["mount"]["source"],', "True,", sc_reader_other_source),
    ("p1_2_detach_unchecked", "            if not evaluate_detached(vas):\n                return False", "            if False:\n                return False", sc_not_detached),
    ("p1_2_attach_unchecked", 'return len(vas) == 1 and ((vas[0].get("status") or {}).get("attached") is True)', "return True", sc_never_attached),
    ("p1_2_host_unpublish_unchecked", "return host_mounts is None or not host_pod_csi_mounts(host_mounts(), pod_uid)", "return True", sc_host_mount_lingers),
    # P1-3: baseline before the patch, growth on the same objects.
    ("p1_3_baseline_not_below_target", "        pv_cap < target_bytes and pvc_cap < target_bytes,", "        True,", sc_initial_already_large),
    ("p1_3_growth_over_baseline_ignored", 'if not (pv_cap >= target_bytes and pv_cap > baseline["pv_initial"]):', "if not (pv_cap >= target_bytes):", k_expansion),
    ("p1_3_pv_uid_unchecked", "    if _uid_of(pv) != pv_uid:\n        raise FatalError(", "    if False:\n        raise FatalError(", sc_pv_replaced_during_expansion),
    ("p1_3_patch_without_preconditions", '                "metadata": {"uid": state.pvc_uid, "resourceVersion": rv},\n', "", sc_resize_patch_preconditions),
    ("p1_3_pv_growth_unchecked", '            "PV capacity expanded on the same PV",\n            t,\n            2.0,\n            lambda: evaluate_expansion(', '            "PV capacity expanded on the same PV",\n            t,\n            2.0,\n            lambda: True or evaluate_expansion(', sc_expand_disabled),
    # P1-4: continuous lease freshness.
    ("p1_4_harness_freshness_ignored", "                elif s.t - last_change_t > duration + interval_s:", "                elif False:", k_lease_window),
    ("p1_4_server_gap_ignored", "                    if gap > duration:", "                    if False:", k_lease_window),
    ("p1_4_sampling_gap_ignored", "                if s.t - prev_t > duration:", "                if False:", k_lease_window),
    ("p1_4_duration_not_required", 'errors.append(f"lease has no positive leaseDurationSeconds ({baseline.duration_s!r})")', "pass", sc_lease_no_duration),
    ("p1_4_single_sample_window", "            if CLOCK() - w0 >= args.lease_window_s:", "            if True:", sc_happy),
    ("lease_transitions_ignored", "        if s.transitions != baseline.transitions:", "        if False:", sc_lease_transitions),
    ("lease_holder_ignored", "        if s.holder != baseline.holder:", "        if False:", sc_lease_holder_flip),
    ("lease_recreation_ignored", "        if s.uid != baseline.uid:", "        if False:", sc_lease_recreated),
    ("provisioner_restarts_ignored", "if last_restarts != first_restarts:", "if False:", sc_provisioner_restart),
    ("lease_window_ignored", "if window_s < min_window_s:", "if False:", k_lease_window),
    # P1-5: reclaim deletes the backing filer data.
    ("pv_present_counts_as_reclaimed", "if get_code == 404:\n        return True", "if get_code in (200, 404):\n        return True", sc_pv_not_reclaimed),
    ("p1_5_filer_absence_unchecked", '        result.get("http") == 404,', "        True,", sc_filer_data_retained),
    ("p1_5_reclaim_probe_skipped", "        file_res, dir_res, sentinel_res = filer_probe([payload_url, dir_url, sentinel_url])", '        file_res, dir_res, sentinel_res = {"http": 404}, {"http": 404}, {"http": 200, "rc": 0, "sha256": sentinel_sha, "size": sentinel_size}', sc_filer_data_retained),
    ("p1_5_backing_dir_unchecked", '"directory": evaluate_filer_absent(dir_res, f"directory {filer_dir}"),', '"directory": {"http": 404},', sc_filer_dir_retained),
    # P1-6: preflight refuses foreign storage consumers.
    ("preflight_ignores_csidriver", '    if code == 200:\n        raise OwnershipError(f"a CSIDriver', '    if code == 999:\n        raise OwnershipError(f"a CSIDriver', sc_foreign_csidriver),
    ("p1_6_consumers_ignored", "    if consumers:\n        raise OwnershipError(", "    if False:\n        raise OwnershipError(", sc_foreign_storageclass),
    ("p1_6_storageclass_ignored", '        if sc.get("provisioner") == DRIVER_NAME:', "        if False:", sc_foreign_storageclass),
    ("p1_6_pv_ignored", '            (spec.get("csi") or {}).get("driver") == DRIVER_NAME\n            or', "            False\n            or", sc_foreign_pv),
    ("p1_6_pvc_ignored", "            any(ann.get(a) == DRIVER_NAME for a in STORAGE_PROVISIONER_ANNOTATIONS)", "            False", sc_foreign_pvc),
    ("p1_6_volumeattachment_ignored", '        if (va.get("spec") or {}).get("attacher") == DRIVER_NAME:', "        if False:", sc_foreign_volumeattachment),
    # P1-7: recorded creation uids for every patch / delete.
    ("namespace_conflict_not_ownership", '            raise OwnershipError(f"namespace {names.namespace} already exists', '            pass\n        if False:\n            raise OwnershipError(f"namespace {names.namespace} already exists', sc_foreign_namespace),
    ("owned_ignores_labels", "if labels.get(RUN_TOKEN_LABEL) != token or labels.get(GATE_LABEL) != GATE:", "if False:", sc_relabel_storageclass),
    ("owned_ignores_uid", 'if not uid or meta.get("uid") != uid:', "if not uid:", k_owned_by_run),
    ("teardown_skips_owner_check", "        if not owned(live):\n", "        if False:\n", sc_relabel_storageclass),
    ("delete_without_precondition", '"preconditions": {"uid": uid},', '"preconditions": {},', k_delete_precondition),
    ("ledger_accepts_unlabelled", '(meta.get("labels") or {}).get(RUN_TOKEN_LABEL) == self.token,\n            f"created {kind}/{name} does not carry this run\'s token label",', 'True,\n            f"created {kind}/{name} does not carry this run\'s token label",', k_ledger_record),
    ("p1_7_pvc_replacement_ignored", "            if _uid_of(pvc) != state.pvc_uid:\n                raise OwnershipError(", "            if False:\n                raise OwnershipError(", sc_replaced_pvc_never_patched_or_deleted),
    ("p1_7_reclaim_deletes_live_uid", "        rc = api.delete(pvc_path, state.pvc_uid)", "        rc = api.delete(pvc_path, _uid_of(api.get(pvc_path)[1]))", sc_replaced_pvc_before_reclaim),
    ("p1_7_pod_replacement_ignored", "                if code == 200 and _uid_of(live) != uid:\n                    raise OwnershipError(f\"{role} Pod was replaced", "                if False:\n                    raise OwnershipError(f\"{role} Pod was replaced", sc_replaced_pod_never_deleted),
    ("p1_7_pv_claim_uid_ignored", '        ref.get("uid") == pvc_uid\n        and', "        True\n        and", sc_foreign_retain_pv_never_deleted),
    ("pv_driver_unchecked", 'check(csi.get("driver") == DRIVER_NAME,', "check(True,", k_pvc_bound),
    ("claimref_uid_unchecked", 'ref.get("name") == names.pvc and ref.get("uid") == pvc_uid,', 'ref.get("name") == names.pvc,', k_pvc_bound),
    # P1-8: provisioned-but-unbound PVs found by claimRef.uid.
    ("p1_8_pv_scan_skipped", '            step("PersistentVolume scan", lambda: scan_pvs(pvs))', "            pass", sc_unbound_pv_cleaned),
    # P1-9: transient retries, every item attempted.
    ("p1_9_no_retries", "            if isinstance(exc, ApiError) and exc.code not in TRANSIENT_CODES:", "            if True:", sc_teardown_retries_transient),
    ("p1_9_first_error_aborts", '            out["errors"].append(f"{label}: {type(exc).__name__}: {exc}")', '            out["errors"].append(f"{label}: {type(exc).__name__}: {exc}")\n            raise', sc_teardown_continues_after_failure),
    # P1-10: signals.
    ("p1_10_signal_not_raised", "            return\n        self._raised = True\n        raise Cancelled(name)", "            return\n        return", sc_sigterm_mid_run),
    ('p1_10_teardown_unshielded', '    with SIGNALS.shielded():  # R4 P1-3: armed before the try', '    with contextlib.nullcontext():  # R4 P1-3: armed before the try', sc_signal_during_teardown_is_shielded),
    ("p1_10_cancel_not_failing", '    if report.get("cancelled"):', "    if False:", k_finalize_forged_identity),
    ("p1_10_handlers_not_installed", "    SIGNALS.install()  # both modes", "    pass  # both modes", k_main_installs_signals),
    # P1-11: `server` subcommand, early exit.
    ("p1_11_no_server_subcommand", '        "server",\n        "--single-node",', '        "--single-node",', k_node_local_layout),
    ("p1_11_early_exit_waits", "                raise FatalError(f\"rustkube-server-single exited", "                raise VerificationError(f\"rustkube-server-single exited", sc_node_local_early_exit),
    # P1-12: reachable API.
    ("p1_12_loopback_bind", '"--bind-addr", f"0.0.0.0:{api_port}",', '"--bind-addr", f"127.0.0.1:{api_port}",', k_node_local_layout),
    ("p1_12_loopback_advertise", '"--advertise-host", node_ip,', '"--advertise-host", "127.0.0.1",', k_node_local_layout),
    # P1-13: kubelet paths derived from --data-dir.
    ("p1_13_hardcoded_kubelet_root", 'f"{data}/kubelet", rustkube_csi_root=True', '"/var/lib/kubelet", rustkube_csi_root=True', k_node_local_layout),
    ("p1_13_global_mount_socket", 'mount_socket_host_dir=f"{data}/seaweedfs-mount"', "mount_socket_host_dir=MOUNT_SOCKET_DIR", k_node_local_layout),
    # P1-14: trusted base, exclusive run dir, pinned identity.
    ("p1_14_world_writable_allowed", 'check(not (st.st_mode & stat.S_IWOTH), f"{where} is world-writable")', 'check(True, f"{where} is world-writable")', k_trusted_dirs),
    ("p1_14_owner_unchecked", "check(st.st_uid in (0, euid),", "check(True,", k_trusted_dirs),
    ("p1_14_symlinks_followed", "_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |", "_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY |", k_trusted_dirs),
    ("p1_14_identity_unchecked", "            and (st.st_dev, st.st_ino) == (self.dev, self.ino)\n            and (fst.st_dev, fst.st_ino) == (self.dev, self.ino)\n            and (lst.st_dev, lst.st_ino) == (self.dev, self.ino)\n            and (live_st.st_dev, live_st.st_ino) == (self.dev, self.ino)", "            and True", k_run_dir_identity),
    ("p1_14_existing_dir_adopted", "        except FileExistsError:\n            continue", "        except FileExistsError:\n            pass", k_run_dir_identity),
    # P1-15: mountinfo before rmtree.
    ("p1_15_rmtree_despite_mounts", '        if left:\n            res["mounts_left"]', '        if False:\n            res["mounts_left"]', sc_node_local_mount_stuck),
    ("p1_15_no_detach", "                umount(mp)\n", "                pass\n", sc_node_local_mount_detached),
    ("p1_15_malformed_records_accepted", 'check(len(fields) >= 10 and b"" not in fields,', "check(True,", k_mountinfo_parse),
    ("p1_15_sibling_prefix_beneath", 'e.mount_point == root or e.mount_point.startswith(root + b"/")', "e.mount_point.startswith(root)", k_mountinfo_parse),
    # P1-16: verdict only after shutdown + cleanup checks.
    ("p1_16_forced_kill_ignored", '    if srv.get("forced_kill"):', "    if False:", sc_node_local_forced_kill),
    ("p1_16_exit_code_ignored", '    if srv.get("started") and srv.get("exit_code") != 0:', "    if False:", sc_node_local_nonzero_exit),
    ("p1_16_descendants_ignored", '        if first:\n            problems.append(f"{len(first)} server descendant', '        if False:\n            problems.append(f"{len(first)} server descendant', sc_node_local_descendant),
    ("p1_16_populated_cgroup_ignored", '            if cg_res["populated"]:', "            if False:", sc_node_local_cgroup_populated),
    ("p1_16_run_dir_leftover_ignored", '        if rd is not None and not out["run_dir"]["removed"]:', "        if False:", sc_node_local_mount_stuck),
    ("p1_16_unclean_cleanup_counts", '        elif cleanup.get("clean") is not True:', "        elif False:", k_finalize_forged_identity),
    ("p1_16_finalized_before_cleanup", "            finalize=False,\n        )", "            finalize=True,\n        )", sc_node_local_happy),
    # --- Astra R2 P1-1..P1-14 mutation kills ----------------------------------
    # R2 P1-1: AF_UNIX 108-byte limit & exit 2.
    ("r2_p1_1_socket_limit_unchecked", "        if n > UNIX_PATH_MAX:", "        if False:", k_r2_p1_1_unix_socket_limit),
    ("r2_p1_1_usage_error_exits_1", "    except UsageError as exc:\n        log(f\"FAIL: {exc}\")\n        return 2", "    except UsageError as exc:\n        log(f\"FAIL: {exc}\")\n        return 1", k_r2_p1_1_unix_socket_limit),
    # R2 P1-2: non-canonical `//` paths rejected.
    ("r2_p1_2_double_slash_allowed", '    check("//" not in raw,', "    check(True,", k_r2_p1_2_canonical_paths),
    ("r2_p1_2_mounts_beneath_double_slash", 'and not root.startswith(b"//") and b"//" not in root,', "and True,", k_r2_p1_2_canonical_paths),
    # R2 P1-3: group-writable ancestors + lstat + mnt_id before launch/unmount/delete.
    ("r2_p1_3_group_writable_allowed", 'check(not (st.st_mode & stat.S_IWGRP), f"{where} is group-writable")', 'check(True, f"{where} is group-writable")', k_r2_p1_3_group_writable_ancestor),
    ("r2_p1_3_lstat_unchecked", "            and (lst.st_dev, lst.st_ino) == (self.dev, self.ino)\n            and (live_st.st_dev, live_st.st_ino) == (self.dev, self.ino)\n            and (bst.st_dev, bst.st_ino) == self.base_id", "            and (bst.st_dev, bst.st_ino) == self.base_id", k_r2_p1_3_run_dir_lstat_and_mnt_id),
    ("r2_p1_3_mnt_id_unchecked", "            and live_mnt == self.mnt_id\n            and base_mnt == self.base_mnt_id", "            and True", k_r2_p1_3_run_dir_lstat_and_mnt_id),
    ("r2_p1_3_pre_launch_intact_skipped", '        check(rd.intact(), "run dir identity changed before server launch")', "        pass", k_r2_p1_3_run_dir_lstat_and_mnt_id),
    ("r2_p1_3_pre_umount_intact_skipped", '            if not rd.intact():\n                res["error"] = "run dir identity changed before umount; refusing to unmount"', '            if False:\n                res["error"] = "run dir identity changed before umount; refusing to unmount"', k_r2_p1_3_run_dir_lstat_and_mnt_id),
    # R2 P1-4: pinned OwnedCgroup dir_fd.
    ("r2_p1_4_cgroup_events_by_path", 'fd = os.open("cgroup.events", os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=cg.dir_fd)', 'fd = os.open(f"{cg.path}/cgroup.events", os.O_RDONLY)', k_r2_p1_4_pinned_cgroup),
    ("r2_p1_4_cgroup_kill_by_path", 'fd = os.open("cgroup.kill", os.O_WRONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=cg.dir_fd)', 'fd = os.open(f"{cg.path}/cgroup.kill", os.O_WRONLY)', k_r2_p1_4_pinned_cgroup),
    ("r2_p1_4_cgroup_rmdir_unchecked", "    if not cg.intact():\n        return False, \"cgroup identity changed before rmdir", "    if False:\n        return False, \"cgroup identity changed before rmdir", k_r2_p1_4_pinned_cgroup),
    # R2 P1-5: no /tmp/b or /tmp/h in probe script.
    ("r2_p1_5_probe_uses_tmp_b", '    \'rm -f "$d/b" "$d/h"; \'', "    'rm -f /tmp/b /tmp/h; '", k_r2_p1_5_probe_private_tmpdir),
    # R2 P1-6: pending create intent recorded BEFORE create and reconciled on teardown.
    ("r2_p1_6_ns_pending_skipped", "    obj = build_namespace(names)\n    _, _, path = ledger.mark_pending(obj)", "    obj = build_namespace(names)\n    path = object_path('Namespace', names.namespace)", sc_r2_p1_6_interrupted_creates_reconciled),
    ("r2_p1_6_cluster_pending_skipped", "def create_cluster_object(api: Any, obj: dict[str, Any], ledger: OwnershipLedger) -> dict[str, Any]:\n    _, _, path = ledger.mark_pending(obj)", "def create_cluster_object(api: Any, obj: dict[str, Any], ledger: OwnershipLedger) -> dict[str, Any]:\n    path = object_path(obj['kind'], obj['metadata']['name'])", sc_r2_p1_6_interrupted_creates_reconciled),
    ("r2_p1_6_reconcile_skipped", "    for kind, name, path in list(ledger.pending):", "    for kind, name, path in []:", sc_r2_p1_6_interrupted_creates_reconciled),
    # R2 P1-7: PVC adoption gated on pvc_create_attempted AND Namespace UID match.
    ("r2_p1_7_adopt_without_attempted", "        if not state.pvc_uid and state.pvc_create_attempted:", "        if not state.pvc_uid:", sc_r2_p1_7_pvc_adoption_gated),
    ("r2_p1_7_adopt_ignores_ns_uid", '        def adopt_unrecorded_pvc() -> None:\n            # Only run if PVC creation was actually attempted AND the original\n            # Namespace UID still matches.\n            if ns_state(pvc_label) != "ok":\n                return', '        def adopt_unrecorded_pvc() -> None:\n            if False:\n                return', sc_r2_p1_7_pvc_adoption_gated),
    ("r2_p1_7_remove_pvc_ignores_ns_uid", '        def remove_pvc() -> None:\n            if not state.pvc_uid:\n                return\n            if ns_state(pvc_label) != "ok":\n                return', '        def remove_pvc() -> None:\n            if not state.pvc_uid:\n                return\n            if False:\n                return', sc_r2_p1_7_pvc_adoption_gated),
    # R2 P1-8: post-namespace PV re-scan.
    ("r2_p1_8_post_ns_pv_scan_skipped", '            step("PersistentVolume post-namespace scan", lambda: scan_pvs(late_pvs))', "            pass", sc_r2_p1_8_late_pv_after_namespace_delete),
    # R2 P1-9: VolumeAttachment disappearance in unpublish + teardown.
    ("r2_p1_9_detached_accepts_attached_false", "def evaluate_detached(vas: list[dict[str, Any]]) -> bool:\n    \"\"\"Every VolumeAttachment for the volume must have actually disappeared.\"\"\"\n    return len(vas) == 0", 'def evaluate_detached(vas: list[dict[str, Any]]) -> bool:\n    return all((va.get("status") or {}).get("attached") is not True for va in vas)', sc_r2_p1_9_va_disappearance),
    ("r2_p1_9_teardown_va_check_skipped", '        step("VolumeAttachment cleanup check", verify_vas_gone)', "        pass", sc_r2_p1_9_va_disappearance),
    # R2 P1-10: TimeoutExpired retried by with_retries.
    ("r2_p1_10_timeout_not_retried", "        except (ApiError, subprocess.TimeoutExpired) as exc:", "        except ApiError as exc:", sc_r2_p1_10_timeout_expired_retried),
    # R2 P1-11: strict teardown deadline enforcement.
    ("r2_p1_11_step_runs_past_deadline", '        if expired():\n            out["deadline_expired"] = True\n            out["leaked"].append(f"{label} (teardown deadline expired)")\n            return', '        if False:\n            out["deadline_expired"] = True\n            out["leaked"].append(f"{label} (teardown deadline expired)")\n            return', k_r2_p1_11_strict_teardown_deadline),
    ("r2_p1_11_retry_sleep_not_clamped", "                delay = min(delay, rem)", "                delay = delay", k_r2_p1_11_strict_teardown_deadline),
    ("r2_p1_11_kubectl_timeout_not_capped", "            eff_timeout = min(float(self.timeout), max(float(timeout_s), 0.001))", "            eff_timeout = float(self.timeout)", k_r2_p1_11_strict_teardown_deadline),
    # R2 P1-12: node-side unpublish evidence required for counts_for_gate.
    ("r2_p1_12_finalize_ignores_node_unpublish", "        and node_unpub\n", "        and True\n", sc_r2_p1_12_kubeconfig_without_host_mounts_never_counts),
    # R2 P1-13: lease freshness rejects slow creep.
    ("r2_p1_13_lease_lag_ignored", "                if lag > duration:", "                if False:", sc_r2_p1_13_lease_slow_creep),
    # R2 P1-14: filer backing-store sentinel continuity across reclaim.
    ("r2_p1_14_sentinel_after_unchecked", '"sentinel_after": evaluate_filer_present(sentinel_res, sentinel_sha, sentinel_size),', '"sentinel_after": {"http": 200},', sc_r2_p1_14_filer_sentinel_continuity),
    ("r2_p1_14_sentinel_write_skipped", '        sentinel_write = evaluate_filer_written(filer_write(sentinel_path, sentinel_data), f"sentinel {sentinel_path}")', '        sentinel_write = {"http": 201}', sc_happy),
    # --- Astra R3 P1-1..P1-8 mutation kills ----------------------------------
    # R3 P1-1: payload (exact digest) still present right before the PVC delete.
    ("r3_p1_1_payload_precheck_skipped", "            payload_before = evaluate_filer_present(pre_payload_res, want_sha, len(payload))", '            payload_before = {"http": 200}', sc_r3_p1_1_payload_lost_before_reclaim),
    ("r3_p1_1_payload_not_probed", "        pre_sentinel_res, pre_payload_res = filer_probe([sentinel_url, payload_url])", '        pre_sentinel_res, pre_payload_res = filer_probe([sentinel_url])[0], {"http": 200, "rc": 0, "sha256": want_sha, "size": len(payload)}', sc_r3_p1_1_payload_lost_before_reclaim),
    # R3 P1-2: strict list envelopes.
    ("r3_p1_2_items_lenient", '    check(isinstance(items, list), f"malformed {what} list response: items is {type(items).__name__}, not a list")', "    items = items or []", k_r3_p1_2_list_envelope),
    ('r3_p1_2_preflight_lenient', 'check(code == 200, f"cannot list {what} (HTTP {code})")\n    return list_envelope(body, what, kind)', 'check(code == 200, f"cannot list {what} (HTTP {code})")\n    return [i for i in (body or {}).get("items") or [] if isinstance(i, dict)]', sc_r3_p1_2_preflight_malformed_lists),
    ('r3_p1_2_teardown_lenient', 'check(code == 200, f"cannot list {what} (HTTP {code})")\n        return list_envelope(body, what, kind)', 'check(code == 200, f"cannot list {what} (HTTP {code})")\n        return [i for i in (body or {}).get("items") or [] if isinstance(i, dict)]', sc_r3_p1_2_teardown_malformed_lists),
    # R3 P1-3: owned process groups, escalation, verified drainage.
    ("r3_p1_3_no_new_session", "                start_new_session=True,\n            )", "                start_new_session=False,\n            )", k_r3_p1_3_kubectl_process_group),
    ('r3_p1_3_kill_only_kubectl', '                drained = stop_owned_group(proc, term_grace_s=term_grace_s, kill_grace_s=kill_grace_s)', '                proc.kill()\n                proc.wait()\n                drained = True', k_r3_p1_3_kubectl_process_group),
    ('r3_p1_3_no_sigkill_escalation', '    for sig, grace in ((None, 0.0), (signal.SIGTERM, term_grace_s), (signal.SIGKILL, kill_grace_s)):', '    for sig, grace in ((None, 0.0), (signal.SIGTERM, term_grace_s)):', k_r3_p1_3_kubectl_process_group),
    ('r3_p1_3_leftover_helpers_ignored', '            return not group_has_live_members(pid, pid)\n        except (ChildProcessError, ProcessLookupError):', '            return True\n        except (ChildProcessError, ProcessLookupError):', k_r3_p1_3_kubectl_process_group),
    ("r3_p1_3_server_signal_not_group", "            ops.killpg(proc.pid, signal.SIGTERM)", "            proc.send_signal(signal.SIGTERM)", sc_r3_p1_3_undrained_keeps_files),
    ("r3_p1_3_single_snapshot", "            if not left:\n                # R6 P1-7", "            if True:\n                drained = not left\n                break\n                # R6 P1-7", k_r3_p1_3_node_local_group_drain),
    ("r3_p1_3_run_dir_removed_undrained", '    elif not drained:\n        out["run_dir"] = {', '    elif False:\n        out["run_dir"] = {', k_r4_p1_4_run_dir_requires_both),
    ("r3_p1_3_cgroup_removed_undrained", "    if cg is not None and cg.created and not drained:", "    if False:", sc_r3_p1_3_undrained_keeps_files),
    # R3 P1-4: signals deferred across ownership transfers.
    ("r3_p1_4_ledger_clear_before_record", "            entry = next((e for e in self.entries if e.path == path and e.uid == uid), None)\n            if entry is None:", "            self.clear_pending(path)\n            entry = next((e for e in self.entries if e.path == path and e.uid == uid), None)\n            if entry is None:", k_r3_p1_4_ledger_transfer),
    ("r3_p1_4_ledger_not_deferred", "        with SIGNALS.deferred():\n            entry = next(", "        with contextlib.nullcontext():\n            entry = next(", k_r3_p1_4_ledger_transfer),
    ("r3_p1_4_deferred_never_raises", "        if self._defer == 0 and self._shield == 0 and self._pending is not None and not self._raised:", "        if False:", sc_r3_p1_4_signal_during_node_ownership),
    ("r3_p1_4_run_dir_not_deferred", "        with SIGNALS.deferred():\n            base_fd = open_trusted_dir(", "        with contextlib.nullcontext():\n            base_fd = open_trusted_dir(", sc_r3_p1_4_signal_during_node_ownership),
    ("r3_p1_4_cgroup_not_deferred", "        with SIGNALS.deferred():\n            cg = create_owned_cgroup(", "        with contextlib.nullcontext():\n            cg = create_owned_cgroup(", sc_r3_p1_4_signal_during_node_ownership),
    ("r3_p1_4_popen_not_deferred", '        with open(server_log, "wb") as fh, SIGNALS.deferred():', '        with open(server_log, "wb") as fh:', sc_r3_p1_4_signal_during_node_ownership),
    # R3 P1-5: removal confined to the pinned run-dir fd.
    ('r3_p1_5_rmtree_by_name', '        rmtree_pinned(rd.dir_fd, rd.dev, rd.mnt_id)', '        __import__("shutil").rmtree(rd.name, dir_fd=rd.base_fd)', k_r3_p1_5_rmtree_confined),
    ("r3_p1_5_final_identity_unchecked", "        if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (rd.dev, rd.ino):", "        if False:", k_r3_p1_5_rmtree_confined),
    ("r3_p1_5_symlink_followed", "        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)\n        if stat.S_ISDIR(st.st_mode):\n            check(st.st_dev == dev,", "        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=True)\n        if stat.S_ISDIR(st.st_mode):\n            check(st.st_dev == dev,", k_r3_p1_5_rmtree_confined),
    # R3 P1-6: atomic report publication.
    ("r3_p1_6_tmp_not_exclusive", "        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |", "        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC |", k_r3_p1_6_publish_atomic),
    ("r3_p1_6_single_write", "            while view:\n                n = os.write(fd, view)", "            if view:\n                n = os.write(fd, view)", k_r3_p1_6_publish_atomic),
    ('r3_p1_6_tmp_not_cleaned', '            with contextlib.suppress(OSError):\n                os.unlink(tmp, dir_fd=self.dir_fd)', '            with contextlib.suppress(OSError):\n                pass', k_r3_p1_6_publish_atomic),
    ('r3_p1_6_write_text', '            pub = ReportFile(report_out)\n            pub.write_temp(_encode(report).encode("utf-8"))', '            pathlib.Path(report_out).write_text(_encode(report), encoding="utf-8")\n            pub = ReportFile(report_out)\n            pub.write_temp(_encode(report).encode("utf-8"))', k_r3_p1_7_main_finalization_signals),
    # R3 P1-7: published verdict and exit status always agree.
    ('r3_p1_7_unshielded_finalization', '    with SIGNALS.shielded():  # R4 P1-3/P1-8: armed before the handlers go live', '    with contextlib.nullcontext():  # R4 P1-3/P1-8: armed before the handlers go live', k_r3_p1_7_cli_exit_matches_published),
    ('r3_p1_7_stdout_unguarded', '    emit_stdout(_encode(report))\n', '    sys.stdout.write(_encode(report))\n    sys.stdout.flush()\n', k_r3_p1_7_cli_exit_matches_published),
    ('r3_p1_7_signals_live_after_publish', '                SIGNALS.absorb()  # R5 P1-1: committed; later signals are recorded only, never republished', '                pass  # R5 P1-1: committed; later signals are recorded only, never republished', k_r4_p1_8_publication_boundary),
    # --- Astra R4 P1-1..P1-9 mutation kills ----------------------------------
    # R4 P1-1: process-group leaders stay unreaped until their group is confirmed gone.
    ('r4_p1_1_communicate_reaps_leader', '                out, err = drain_pipes_unreaped(proc, data, timeout)', '                out, err = proc.communicate(input=data, timeout=timeout)', k_r4_p1_1_kubectl_leader_unreaped),
    ('r4_p1_1_group_check_reaps_leader', '        if peek_exit(pid) is None:\n            return False\n        try:\n            return not group_has_live_members(pid, pid)', '        if proc.poll() is None:\n            return False\n        try:\n            return not group_has_live_members(pid, pid)', k_r4_p1_1_kubectl_leader_unreaped),
    ('r4_p1_1_sid_match_after_reap', '            sid = leader if held else None  # R4 P1-1', '            sid = leader  # R4 P1-1', sc_r4_p1_1_node_local_leader_unreaped),
    ('r4_p1_1_server_reaped_at_stop', '    res["exit_code"] = rc\n    return res', '    res["exit_code"] = rc\n    ops.reap_leader(proc)\n    return res', sc_r4_p1_1_node_local_leader_unreaped),
    ('r4_p1_1_subreaper_reaps_leader', '        if pid != keep and ppid == me and _dead(state):', '        if ppid == me and _dead(state):', k_r3_p1_3_node_local_group_drain),
    # R4 P1-2: one deferral spans the whole child lifecycle; only the wait is cancellable.
    ('r4_p1_2_lifecycle_not_deferred', '    with SIGNALS.deferred():  # R4 P1-2: the whole child lifecycle, Popen .. final reap', '    with contextlib.nullcontext():  # R4 P1-2: the whole child lifecycle, Popen .. final reap', k_r4_p1_2_kubectl_signal_after_drain),
    ('r4_p1_2_wait_not_cancellable', '            with SIGNALS.cancellable("defer"):  # only the wait for the command', '            with contextlib.nullcontext():  # only the wait for the command', k_r3_p1_3_kubectl_process_group),
    # R4 P1-3: guards armed before the cancellable work; no gap at finally entry.
    ('r4_p1_3_window_not_rearmed', '            if lifted:\n                setattr(self, attr, getattr(self, attr) + 1)', '            if False:\n                setattr(self, attr, getattr(self, attr) + 1)', sc_r4_p1_3_gate_signal_at_every_line),
    ('r4_p1_3_pending_not_raised_in_window', '        try:\n            self._raise_pending()\n            yield', '        try:\n            yield', sc_r4_p1_3_gate_signal_at_every_line),
    ('r4_p1_3_node_local_unarmed', '    with SIGNALS.shielded():  # R4 P1-3: node-local, armed before the try', '    with contextlib.nullcontext():  # R4 P1-3: node-local, armed before the try', sc_r4_p1_3_node_local_signal_at_every_line),
    # R4 P1-4: run dir removed only with an empty process scan AND an empty, removed cgroup.
    ('r4_p1_4_run_dir_removed_with_populated_cgroup', '    elif not cg_clear:', '    elif False:', sc_r4_p1_4_populated_cgroup_keeps_run_dir),
    ('r4_p1_4_stale_populated_scan', '            if cg_res["populated_final"]:', '            if False:', sc_r4_p1_4_populated_cgroup_keeps_run_dir),
    # R4 P1-5: never descend into a directory on another mount (mount ID, fail closed).
    ('r4_p1_5_child_mount_unchecked', '                check(fd_mnt_id(child) == mnt_id, f"refusing to cross a mount at {name!r} (mount ID differs)")', '                pass', k_r4_p1_5_rmtree_mount_id),
    # R4 P1-6: removal proven on the pinned inode, not the name.
    ('r4_p1_6_removed_by_name', '        res["removed"] = os.fstat(rd.dir_fd).st_nlink == 0', '        res["removed"] = not rd.exists()', k_r4_p1_6_rmdir_swap_detected),
    # R4 P1-7: per-kind list item schemas.
    ('r4_p1_7_va_schema_skipped', '    "VolumeAttachment": _schema_volume_attachment,', '    "VolumeAttachment": lambda _item: None,', sc_r4_p1_7_metadata_only_items),
    ('r4_p1_7_csinode_schema_skipped', '    "CSINode": _schema_csinode,', '    "CSINode": lambda _item: None,', sc_r4_p1_7_metadata_only_items),
    ('r4_p1_7_pod_schema_skipped', '    "Pod": _schema_pod,', '    "Pod": lambda _item: None,', sc_r4_p1_7_metadata_only_items),
    ('r4_p1_7_item_problem_ignored', '        check(problem is None, f"malformed {what} list response: item {i} {problem}")', '        pass', k_r4_p1_7_item_schemas),
    ('r4_p1_7_csinode_drivers_optional', '    if "drivers" not in spec:\n        return "has no spec.drivers"', '    if False:\n        return "has no spec.drivers"', k_r4_p1_7_item_schemas),
    # R4 P1-8: one atomic publication boundary.
    ('r4_p1_8_pre_commit_check_skipped', '                if signalled_before_cutoff(seen) and not last:  # R6 P1-3: THE cutoff\n                    pub.abort()', '                if False:\n                    pub.abort()', k_r4_p1_8_publication_boundary),
    ('r4_p1_8_held_signals_not_collected', '    collect_held_signals()\n    if signal.sigpending() & set(SignalGuard.SIGNALS):  # R6 P1-3: arrived after the collection\n        return True\n', '', k_r3_p1_7_cli_exit_matches_published),
    ('r4_p1_8_commit_not_blocked', '            with blocked_signals():\n                if signalled_before_cutoff(seen) and not last:  # R6 P1-3: THE cutoff', '            with contextlib.nullcontext():\n                if signalled_before_cutoff(seen) and not last:  # R6 P1-3: THE cutoff', k_r4_p1_8_publication_boundary),
    ('r4_p1_8_stdout_commit_not_absorbed', '                SIGNALS.absorb()  # commit point: stdout carries this verdict', '                pass  # commit point: stdout carries this verdict', k_r4_p1_8_publication_boundary),
    ('r4_p1_8_exit_not_signal_coded', '            return 128 + int(signal.Signals[str(cancelled[0])])', '            return 1', k_r4_p1_8_publication_boundary),
    # R4 P1-9: publication I/O errors never leave contradictory verdicts.
    ('r4_p1_9_dir_fsync_suppressed', '        os.fsync(self.dir_fd)  # R4 P1-9: durability of the rename; never suppressed', '        pass  # R4 P1-9: durability of the rename; never suppressed', k_r4_p1_9_publication_errors),
    ('r4_p1_9_no_retraction', '        if committed is not None:\n            recovery = committed.retract(', '        if False:\n            recovery = committed.retract(', k_r4_p1_9_publication_errors),
    ('r4_p1_9_publication_error_not_failing', '        report["publication_error"] = pub_error  # R4 P1-9: FAIL on stdout, exit 1', '        pass', k_r4_p1_9_publication_errors),
    ('r4_p1_9_stdout_before_file', '    pub_error: str | None = None\n    committed: ReportFile | None = None\n', '    pub_error: str | None = None\n    committed: ReportFile | None = None\n    _snapshot_verdict(report)\n    emit_stdout(_encode(report))\n', k_r4_p1_9_publication_errors),
    ('r4_p1_9_dir_close_error_ignored', '                pub.sync()\n                pub.close()\n                collect_held_signals()  # R6 P1-3', '                pub.sync()\n                with contextlib.suppress(OSError):\n                    pub.close()\n                collect_held_signals()  # R6 P1-3', k_r4_p1_9_publication_errors),
    # --- Astra R5 P1-1..P1-8 mutation kills ----------------------------------
    # R5 P1-1: os.replace is the commit: a later signal is absorbed, never republished.
    ('r5_p1_1_post_commit_republish', '                collect_held_signals()  # R6 P1-3: absorb (sigtimedwait) what arrived after the cutoff\n            break', '                collect_held_signals()  # R6 P1-3: absorb (sigtimedwait) what arrived after the cutoff\n                if len(SIGNALS.received) != seen and not last:\n                    continue\n            break', k_r5_p1_1_single_verdict),
    ('r5_p1_1_pre_commit_check_after_replace', '                if signalled_before_cutoff(seen) and not last:  # R6 P1-3: THE cutoff\n                    pub.abort()  # R4 P1-8: a pre-commit signal never renames this verdict into place\n                    continue\n                pub.commit()\n', '                pub.commit()\n                if signalled_before_cutoff(seen) and not last:\n                    continue\n', k_r5_p1_1_single_verdict),
    # R5 P1-2: retraction through the pinned parent, identity-checked, reported.
    ('r5_p1_2_retract_by_pathname', '            rp = ReportFile(self.dest, dir_fd=self.pin_fd)  # R5 P1-2: the pinned parent, not the pathname', '            rp = ReportFile(self.dest)  # R5 P1-2: the pinned parent, not the pathname', k_r5_p1_2_retraction_pinned),
    ('r5_p1_2_identity_unchecked', '        return stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == self.committed_id', '        return True', k_r5_p1_2_retraction_pinned),
    ('r5_p1_2_unlink_by_pathname', '            os.unlink(self.base, dir_fd=self.pin_fd)', '            os.unlink(self.dest)', k_r5_p1_2_retraction_pinned),
    ('r5_p1_2_recovery_not_reported', '        report["publication_recovery"] = recovery  # R5 P1-2: machine-readable, on stdout too', '        pass', k_r5_p1_2_retraction_pinned),
    ('r5_p1_2_parent_followed', '            self.dir_fd = os.open(parent or "/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |', '            self.dir_fd = os.open(parent or "/", os.O_RDONLY | os.O_DIRECTORY |', k_r5_p1_2_retraction_pinned),
    # R5 P1-3: the readiness probe never reaps the server.
    ('r5_p1_3_readiness_reaps', '            rc = ops.peek_exit(proc)  # R5 P1-3: never reaps; the leader stays pinned for cleanup', '            rc = proc.poll()  # R5 P1-3: never reaps; the leader stays pinned for cleanup', sc_r5_p1_3_readiness_never_reaps),
    # R5 P1-4: group emptiness decided on a frozen group; /proc errors fail closed.
    ('r5_p1_4_group_not_frozen', '    os.killpg(pgid, signal.SIGSTOP)  # R5 P1-4: freeze before the scan', '    pass  # R5 P1-4: freeze before the scan', k_r5_p1_4_frozen_group_scan),
    ('r5_p1_4_group_not_continued', '        with contextlib.suppress(ProcessLookupError):\n            os.killpg(pgid, signal.SIGCONT)', '        pass', k_r5_p1_4_frozen_group_scan),
    ('r5_p1_4_quiet_unfrozen', '        try:\n            return not group_has_live_members(pid, pid)', '        try:\n            return not live_group_members(pid, pid)', k_r4_p1_1_kubectl_leader_unreaped),
    ('r5_p1_4_proc_errors_read_as_exit', '        except (FileNotFoundError, ProcessLookupError):  # R5 P1-4: exited meanwhile, nothing else', '        except OSError:  # R5 P1-4: exited meanwhile, nothing else', k_r5_p1_4_proc_errors_fail_closed),
    # R5 P1-5: pidfd, starttime re-verified after it is opened, unsignalable = survivor.
    ('r5_p1_5_starttime_not_reverified', '        if now != starttime:\n            return "stale"', '        if False:\n            return "stale"', k_r5_p1_5_real_pidfd),
    ('r5_p1_5_verified_before_pidfd', '    try:\n        fd = ops.pidfd_open(pid)\n    except ProcessLookupError:\n        return "gone"\n    except Exception as exc:  # noqa: BLE001 - ENOSYS, EPERM, ... : never a numeric kill\n        return f"unsignalable: pidfd_open: {exc}"\n    try:\n        try:\n            now = ops.proc_starttime(pid)  # R5 P1-5: re-verified AFTER the pidfd pins it\n        except Exception as exc:  # noqa: BLE001\n            return f"unsignalable: starttime: {exc}"\n        if now is None:\n            return "gone"\n        if now != starttime:\n            return "stale"\n', '    try:\n        now = ops.proc_starttime(pid)  # checked BEFORE the pidfd is opened\n    except Exception as exc:  # noqa: BLE001\n        return f"unsignalable: starttime: {exc}"\n    if now is None:\n        return "gone"\n    if now != starttime:\n        return "stale"\n    try:\n        fd = ops.pidfd_open(pid)\n    except ProcessLookupError:\n        return "gone"\n    except Exception as exc:  # noqa: BLE001 - ENOSYS, EPERM, ... : never a numeric kill\n        return f"unsignalable: pidfd_open: {exc}"\n    try:\n', sc_r5_p1_5_pidfd_reverified),
    ('r5_p1_5_unsignalable_not_survivor', 'could not be signalled through a verified pidfd")\n            drained = False', 'could not be signalled through a verified pidfd")', sc_r5_p1_5_pidfd_reverified),
    # R5 P1-6: cgroup removal proven on the pinned cgroup fd.
    ('r5_p1_6_rmdir_unverified', '    if removed:\n        return True, None', '    if True:\n        return True, None', sc_r5_p1_6_cgroup_removal_pinned),
    ('r5_p1_6_name_absence_trusted', '    if os.fstat(cg.dir_fd).st_nlink == 0:\n        return True, None  # already unlinked (our inode, not the name)', '    if not os.path.lexists(cg.path):\n        return True, None  # already unlinked (our inode, not the name)', sc_r5_p1_6_cgroup_removal_pinned),
    # R5 P1-7: every child directory proven unlinked on its own still-open fd.
    ('r5_p1_7_child_unlink_unverified', '                check(os.fstat(child).st_nlink == 0, f"{name!r}: the pinned directory is still linked', '                check(True or os.fstat(child).st_nlink == 0, f"{name!r}: the pinned directory is still linked', k_r5_p1_7_child_swap),
    # R5 P1-8: restartCount is evidence, never defaulted.
    ('r5_p1_8_reader_defaults_zero', '    rc = matches[0].get("restartCount")\n', '    rc = matches[0].get("restartCount") or 0\n', k_r5_p1_8_restart_count),
    ('r5_p1_8_validator_lenient', '            if not _restart_count_ok(cs.get("restartCount")):  # R5 P1-8', '            if False:  # R5 P1-8', k_r5_p1_8_restart_count),
    # --- Astra R6 P1-1..P1-10 mutation kills ----------------------------------
    # R6 P1-1: recovery never escapes finalization.
    ('r6_p1_1_retract_error_escapes', '        except Exception as exc:  # noqa: BLE001 - R6 P1-1: recorded, never escapes finalization', '        except FileNotFoundError as exc:  # noqa: BLE001 - R6 P1-1: recorded, never escapes finalization', k_r6_p1_1_recovery_always_reported),
    ('r6_p1_1_identity_error_read_as_gone', '        except FileNotFoundError:\n            return False\n        return stat.S_ISREG', '        except OSError:\n            return False\n        return stat.S_ISREG', k_r6_p1_1_recovery_always_reported),
    ('r6_p1_1_cli_traceback', '        except Exception as exc:  # noqa: BLE001 - R6 P1-1: recorded, never escapes finalization', '        except ValueError as exc:  # noqa: BLE001 - R6 P1-1: recorded, never escapes finalization', k_r3_p1_7_cli_exit_matches_published),
    # R6 P1-2: one exclusive lock serializes publication and retraction.
    ('r6_p1_2_no_lock', '            pub.lock()  # R6 P1-2: held from before the cutoff until the last retraction step\n', '', k_r6_p1_2_publication_lock),
    ('r6_p1_2_shared_lock', 'fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)', 'fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)', k_r6_p1_2_publication_lock),
    ('r6_p1_2_lock_dropped_at_commit', '                committed = pub\n', '                committed = pub\n                os.close(pub.lock_fd)\n                pub.lock_fd = -1\n', k_r6_p1_2_publication_lock),
    ('r6_p1_2_lock_follows_symlink', '        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)', '        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)', k_r6_p1_2_publication_lock),
    # R6 P1-3: the cutoff is the last sigpending() read right before os.replace.
    ('r6_p1_3_sigpending_unread', '    if signal.sigpending() & set(SignalGuard.SIGNALS):  # R6 P1-3: arrived after the collection\n        return True\n', '', k_r3_p1_7_cli_exit_matches_published),
    ('r6_p1_3_sigpending_unread_unit', '    if signal.sigpending() & set(SignalGuard.SIGNALS):  # R6 P1-3: arrived after the collection', '    if False:  # R6 P1-3: arrived after the collection', k_r6_p1_3_cutoff_unit),
    # R6 P1-4: kernfs removal proof (nlink is synthesized there).
    ('r6_p1_4_kernfs_requires_nlink_zero', '    if fd_fs_magic(cg.dir_fd) != CGROUP2_SUPER_MAGIC:\n        return False', '    if True:\n        return False', k_r6_p1_4_kernfs_removal),
    ('r6_p1_4_kernfs_any_fs', '    if fd_fs_magic(cg.dir_fd) != CGROUP2_SUPER_MAGIC:\n        return False', '    if False:\n        return False', sc_r5_p1_6_cgroup_removal_pinned),
    ('r6_p1_4_live_node_ignored', '        os.close(probe)\n        return False  # our cgroup is alive', '        os.close(probe)  # our cgroup is alive', k_r6_p1_4_kernfs_removal),
    ('r6_p1_4_name_unchecked', '    return (st.st_dev, st.st_ino) != (cg.dev, cg.ino)\n', '    return True\n', k_r6_p1_4_kernfs_removal),
    # R6 P1-5: a Z main thread with live worker threads is a live member.
    ('r6_p1_5_zombie_threads_ignored', '            if has_live_threads(pid, proc_dir):  # R6 P1-5: Z main thread, live workers', '            if False:  # R6 P1-5: Z main thread, live workers', k_r6_p1_5_zombie_main_thread),
    ('r6_p1_5_task_errors_read_as_dead', '        tids = os.listdir(f"{proc_dir}/{pid}/task")\n    except (FileNotFoundError, ProcessLookupError):', '        tids = os.listdir(f"{proc_dir}/{pid}/task")\n    except OSError:', k_r6_p1_5_zombie_main_thread),
    # R6 P1-6: a /proc read error never aborts TERM -> KILL escalation.
    ('r6_p1_6_scan_error_aborts', '            scan_errors.append(f"{type(exc).__name__}: {exc}")\n            return False', '            raise', k_r6_p1_6_scan_error_escalates),
    ('r6_p1_6_unproven_not_reported', '    if scan_errors:\n        raise GroupDrainUnproven', '    if False:\n        raise GroupDrainUnproven', k_r6_p1_6_scan_error_escalates),
    # R6 P1-7: drainage is only declared on a frozen scan.
    ('r6_p1_7_unfrozen_scan_trusted', '                table, left, zombies, members = frozen_scan(sid)\n', '                zombies, members = [], []\n', sc_r6_p1_7_frozen_drain_confirmation),
    ('r6_p1_7_group_not_stopped', '                stopped = True\n                ops.killpg(sid, signal.SIGSTOP)', '                stopped = False', sc_r6_p1_7_frozen_drain_confirmation),
    ('r6_p1_7_cgroup_not_frozen', '                frozen = True\n                ops.freeze_cgroup(cg, True)', '                frozen = True', sc_r6_p1_7_frozen_drain_confirmation),
    ('r6_p1_7_freeze_failure_ignored', '                frozen = True\n                ops.freeze_cgroup(cg, True)', '                frozen = True\n                with contextlib.suppress(OSError):\n                    ops.freeze_cgroup(cg, True)', sc_r6_p1_7_frozen_drain_confirmation),
    ('r6_p1_7_zombies_ignored', '                if not left and not zombies and not members:', '                if not left and not members:', sc_r6_p1_7_frozen_drain_confirmation),
    ('r6_p1_7_members_ignored', '                if not left and not zombies and not members:', '                if not left and not zombies:', sc_r6_p1_7_frozen_drain_confirmation),
    ('r6_p1_7_not_thawed', '                with contextlib.suppress(Exception):\n                    ops.freeze_cgroup(cg, False)', '                pass', sc_r6_p1_7_frozen_drain_confirmation),
    ('r6_p1_7_group_not_continued', '                    ops.killpg(sid or 0, signal.SIGCONT)', '                    pass', sc_r6_p1_7_frozen_drain_confirmation),
    ('r6_p1_7_real_freeze_unconfirmed', '        if events.get("frozen") == "1":\n            return', '        if True:\n            return', k_r6_p1_7_real_freeze_unit),
    # R6 P1-8: ppid-chain matches re-walk their whole ancestry after the pidfd pins them.
    ('r6_p1_8_no_rewalk', '                problem = ancestry_problem(ops.proc_link, pid, starttime, ancestry[1])  # R6 P1-8: re-walked now', '                problem = None  # R6 P1-8: re-walked now', sc_r6_p1_8_recycled_intermediate),
    ('r6_p1_8_chain_skipped', 'ancestry=None if pinned else (table, me)', 'ancestry=None', sc_r6_p1_8_recycled_intermediate),
    ('r6_p1_8_acausal_accepted', '        if child_start is not None and child_start < start:', '        if False:', k_r6_p1_8_ancestry),
    ('r6_p1_8_root_not_required', '        if ppid <= 1 or cur in seen or len(seen) > 4096:\n            return f"pid {pid} does not descend from {root}"', '        if cur in seen or len(seen) > 4096:\n            return None', k_r6_p1_8_ancestry),
    # R6 P1-9: never rmdir(name) unless it still is our linked, pinned child.
    ('r6_p1_9_unlinked_child_rmdir', 'check(os.fstat(child).st_nlink > 0, f"{name!r}: the pinned directory was already unlinked', 'check(True, f"{name!r}: the pinned directory was already unlinked', k_r6_p1_9_unlinked_child_never_rmdir),
    ('r6_p1_9_name_identity_unchecked', 'check((now.st_dev, now.st_ino) == (cst.st_dev, cst.st_ino), f"{name!r} no longer names', 'check(True, f"{name!r} no longer names', k_r6_p1_9_unlinked_child_never_rmdir),
    # R6 P1-10: exactly one status per container name.
    ('r6_p1_10_reader_first_match', '    check(len(matches) <= 1, f"container {container!r} has', '    check(True, f"container {container!r} has', k_r6_p1_10_restart_status_unique),
    ('r6_p1_10_schema_duplicates_accepted', '            if cs["name"] in names:  # R6 P1-10', '            if False:  # R6 P1-10', k_r6_p1_10_restart_status_unique),
    ('r6_p1_10_init_statuses_unchecked', '    for field in ("containerStatuses", "initContainerStatuses"):', '    for field in ("containerStatuses",):', k_r6_p1_10_restart_status_unique),
    ('r5_p1_8_bool_accepted', '    return isinstance(v, int) and not isinstance(v, bool) and v >= 0', '    return isinstance(v, int) and v >= 0', k_r5_p1_8_restart_count),
]


def load_mutant(source: str, tag: str) -> Any:
    name = f"_swfs_mutant_{tag}"
    spec = importlib.util.spec_from_loader(name, loader=None)
    if spec is None:
        raise AssertionError("cannot build module spec")
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(HARNESS)
    module.__rk_source__ = source  # child-process kill checks run the mutant, not the original
    sys.modules[name] = module
    try:
        exec(compile(source, str(HARNESS), "exec"), module.__dict__)  # noqa: S102 - our own source
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def _selected_mutations() -> list[tuple[str, str, str, Callable[[Any], None]]]:
    raw = os.environ.get("RK_MUTATION_SHARD", "").strip()
    if not raw:
        return MUTATIONS
    idx_s, total_s = raw.split("/", 1)
    idx, total = int(idx_s), int(total_s)
    if total < 1 or not (0 <= idx < total):
        raise ValueError(f"invalid RK_MUTATION_SHARD={raw!r}")
    return [m for i, m in enumerate(MUTATIONS) if i % total == idx]


class TestMutations(unittest.TestCase):
    def test_kill_checks_pass_on_unmodified_harness(self) -> None:
        for name, _old, _new, kill in _selected_mutations():
            with self.subTest(mutation=name):
                kill(mod)

    def test_every_mutant_is_killed(self) -> None:
        source = HARNESS.read_text(encoding="utf-8")
        selected = _selected_mutations()
        killed: list[str] = []
        survived: list[str] = []
        for name, old, new, kill in selected:
            with self.subTest(mutation=name):
                self.assertEqual(source.count(old), 1, f"mutation {name}: snippet must occur exactly once")
                mutant = load_mutant(source.replace(old, new, 1), name)
                try:
                    kill(mutant)
                except Exception:  # noqa: BLE001 - a failed or crashing check both kill
                    killed.append(name)
                else:
                    survived.append(name)
                finally:
                    sys.modules.pop(f"_swfs_mutant_{name}", None)
        sys.stderr.write(f"\nmutation summary: {len(killed)}/{len(selected)} killed; survived={survived}\n")
        self.assertEqual(survived, [])
        self.assertEqual(len(killed), len(selected))


if __name__ == "__main__":
    unittest.main()
