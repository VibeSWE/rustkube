#!/usr/bin/env python3
"""Offline unit tests for tools/kube-state-metrics/test_kube_state_metrics.py.

No network, no server, no real kube-state-metrics: the end-to-end tests run
the full gate against an in-memory API server and a fake kube-state-metrics
that renders `/metrics` + `/telemetry` from that store (with fault
injection). `MutationChecks` re-executes mutated copies of the harness source
and requires every mutant to be caught. Safe under `python3 -O` / `-OO`
(only `unittest` assertion methods, no bare `assert`).

    python3 -m unittest discover -s tools/kube-state-metrics -p 'test_unit.py' -v
"""

from __future__ import annotations

import ast
import base64
import contextlib
import copy
import errno
import fcntl
import gzip
import hashlib
import io
import json
import math
import os
import pathlib
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
from typing import Any, Callable

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import test_kube_state_metrics as mod  # noqa: E402

MOD_PATH = pathlib.Path(mod.__file__).resolve()
VERSIONS = mod.load_versions()
PIN = VERSIONS["kube-state-metrics"]
TYPES: dict[str, str] = dict(PIN["default_resources"])
RUSTKUBE_VERSION = {
    "major": "1",
    "minor": "37",
    "gitVersion": "v1.37.3",
    "gitCommit": "rustkube",
    "gitTreeState": "clean",
    "goVersion": "rustc",
    "compiler": "rustc",
    "platform": "linux/amd64",
}
UPSTREAM_VERSION = {**RUSTKUBE_VERSION, "gitCommit": "0123456789abcdef", "compiler": "gc", "goVersion": "go1.25.1"}
FAKE_CSR = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBfake\n-----END CERTIFICATE REQUEST-----\n"
# CPython < 3.13 `fcntl` lacks F_GET_SEALS / F_SEAL_*: stable Linux ABI values as fallbacks.
_F_GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1034)
_SEALS_NEED = (getattr(fcntl, "F_SEAL_WRITE", 0x8) | getattr(fcntl, "F_SEAL_SHRINK", 0x2)
               | getattr(fcntl, "F_SEAL_GROW", 0x4) | getattr(fcntl, "F_SEAL_SEAL", 0x1))
PLAIN_INFO = mod.KubeconfigInfo("https://127.0.0.1:1", "127.0.0.1", 1, None, None, None, "tok", True)


def kc_doc(cluster: str = "    server: https://127.0.0.1:6443\n", user: str = "    token: tok\n", extra: str = "") -> str:
    """A complete kubeconfig whose current-context `rk` selects cluster `rk` + user `admin` (4-space bodies)."""
    return ("apiVersion: v1\nkind: Config\ncurrent-context: rk\nclusters:\n- name: rk\n  cluster:\n" + cluster
            + "contexts:\n- name: rk\n  context:\n    cluster: rk\n    user: admin\nusers:\n- name: admin\n  user:\n"
            + user + extra)


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


def merge_patch(target: Any, patch: Any) -> Any:
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    out = dict(target) if isinstance(target, dict) else {}
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        else:
            out[k] = merge_patch(out.get(k), v)
    return out


def _parse_k8s_quantity(raw: str) -> float:
    raw = raw.strip()
    if raw.endswith("m"):
        return float(raw[:-1]) / 1000.0
    return float(raw)


class FakeApi:
    """In-memory Kubernetes-ish API: CRUD, merge-patch, /status, CSR approval, discovery."""

    def __init__(
        self,
        version: Any = None,
        unserved: tuple[str, ...] = (),
        fail_create: str | None = None,
        node_name: str = mod.DEFAULT_NODE_NAME,
        lost_create_response: str | None = None,
        delete_202_remaining: dict[str, int] | None = None,
        delete_409_same_uid_count: dict[str, int] | None = None,
        on_before_request: Callable[[str, str, Any, "FakeApi"], None] | None = None,
        pv_protection: bool = True,
        late_commit: dict[str, int] | None = None,
        get_status_paths: dict[str, int] | None = None,
    ) -> None:
        self.version = RUSTKUBE_VERSION if version is None else version
        self.unserved = set(unserved)
        self.fail_create = fail_create
        self.lost_create_response = lost_create_response
        self.delete_202_remaining = dict(delete_202_remaining or {})
        self.delete_409_same_uid_count = dict(delete_409_same_uid_count or {})
        self.on_before_request = on_before_request
        # Like RustKube's PV protection controller: a PV keeps `kubernetes.io/pv-protection`
        # (DELETE accepted, object stays) while a PVC still binds it.
        self.pv_protection = pv_protection
        # resource -> GETs of the object path after which a lost POST commits.
        self.late_commit = dict(late_commit or {})
        self.get_status_paths = dict(get_status_paths or {})
        self.kubeconfig_info = mod.KubeconfigInfo(
            "https://127.0.0.1:6443", "127.0.0.1", 6443, b"FAKE CA", None, None, "fake-token", False
        )
        self.store: dict[tuple[str, str | None, str], dict[str, Any]] = {}
        self.rv = 100
        self.calls: list[tuple[str, str]] = []
        self.requests: list[tuple[str, str, Any]] = []
        self._terminating: dict[tuple[str, str | None, str], int] = {}
        self._pv_releasing: set[tuple[str, str | None, str]] = set()
        self._late: dict[tuple[str, str | None, str], list[Any]] = {}
        self._put(("nodes", None, node_name), {"apiVersion": "v1", "kind": "Node",
                                               "metadata": {"name": node_name}, "spec": {}})

    def _put(self, key: tuple[str, str | None, str], obj: dict[str, Any]) -> dict[str, Any]:
        self.rv += 1
        meta = obj.setdefault("metadata", {})
        meta.setdefault("uid", f"uid-{self.rv}")
        meta["resourceVersion"] = str(self.rv)
        meta["generation"] = int(meta.get("generation", 0)) + 1
        if key[0] == "namespaces":
            obj["status"] = {"phase": "Active"}
        self.store[key] = obj
        return obj

    def _delete_key(self, key: tuple[str, str | None, str]) -> None:
        resource, _, name = key
        self.store.pop(key, None)
        self._terminating.pop(key, None)
        self._pv_releasing.discard(key)
        if resource == "namespaces":
            for k in [k for k in self.store if k[1] == name]:
                del self.store[k]

    def _pv_claimed(self, pv_name: str) -> bool:
        return any(
            r == "persistentvolumeclaims" and (o.get("spec") or {}).get("volumeName") == pv_name
            for (r, _, _), o in self.store.items()
        )

    def flush_late_commits(self) -> None:
        """Commit every lost POST that the harness never re-checked (i.e. leaked objects)."""
        for key, (obj, _) in list(self._late.items()):
            del self._late[key]
            self._put(key, obj)

    @staticmethod
    def _split(path: str) -> tuple[str, list[str]] | None:
        segs = [s for s in path.split("/") if s]
        if segs[:2] == ["api", "v1"]:
            return "v1", segs[2:]
        if len(segs) >= 3 and segs[0] == "apis":
            return f"{segs[1]}/{segs[2]}", segs[3:]
        return None

    def request(self, method: str, path: str, body: Any = None, content_type: str = "application/json",
                timeout: float = 15.0) -> tuple[int, Any]:
        if self.on_before_request is not None:
            self.on_before_request(method, path, body, self)
        self.calls.append((method, path))
        self.requests.append((method, path, copy.deepcopy(body)))
        if method == "GET" and path in self.get_status_paths:
            return self.get_status_paths[path], {"message": "injected GET failure"}
        if path == "/version":
            return 200, copy.deepcopy(self.version)
        split = self._split(path)
        if split is None:
            return 404, {"message": "not found"}
        gv, rest = split
        if not rest:
            served = [r for r, i in mod.RESOURCES.items() if i.api_version == gv and r not in self.unserved]
            return 200, {"kind": "APIResourceList", "groupVersion": gv, "resources": [{"name": r} for r in served]}
        ns = None
        if rest[0] == "namespaces" and len(rest) >= 3:
            ns, rest = rest[1], rest[2:]
        resource, name, sub = rest[0], (rest[1] if len(rest) > 1 else None), (rest[2] if len(rest) > 2 else None)
        if resource in self.unserved or resource not in mod.RESOURCES:
            return 404, {"message": f"{resource} not served"}
        key = (resource, ns, name or "")
        if method == "GET" and name is None:
            items = [copy.deepcopy(o) for (r, n, _), o in sorted(self.store.items()) if r == resource and n == ns]
            return 200, {"items": items}
        if method == "POST" and name is None:
            if resource == self.fail_create:
                return 422, {"message": f"{resource} rejected (injected)"}
            obj = copy.deepcopy(body)
            key = (resource, ns, obj["metadata"]["name"])
            if key in self.store:
                return 409, {"message": "AlreadyExists"}
            if resource in self.late_commit:
                # Response lost AND the write is still in flight: it commits later.
                self._late[key] = [obj, self.late_commit[resource]]
                raise TimeoutError(f"lost POST response for {resource}/{obj['metadata']['name']} (commits later)")
            saved = copy.deepcopy(self._put(key, obj))
            if resource == self.lost_create_response:
                raise TimeoutError(f"lost POST response for {resource}/{obj['metadata']['name']}")
            return 201, saved
        if method == "GET" and key in self._late:
            entry = self._late[key]
            entry[1] -= 1
            if entry[1] <= 0:
                del self._late[key]
                self._put(key, entry[0])
        if key not in self.store:
            return 404, {"message": "NotFound"}
        obj = self.store[key]
        if method == "GET" and key in self._pv_releasing and not self._pv_claimed(key[2]):
            self._delete_key(key)
            return 404, {"message": "NotFound"}
        if method == "GET":
            if key in self._terminating:
                rem = self._terminating[key]
                if rem > 0:
                    self._terminating[key] = rem - 1
                    if self._terminating[key] == 0:
                        self._delete_key(key)
                        return 404, {"message": "NotFound"}
            return 200, copy.deepcopy(obj)
        if method == "PATCH" and sub is None:
            if content_type != "application/merge-patch+json":
                return 415, {"message": "unsupported patch"}
            meta = obj["metadata"]
            req_meta = (body or {}).get("metadata") if isinstance(body, dict) else None
            if isinstance(req_meta, dict):
                if "uid" in req_meta and req_meta["uid"] != meta["uid"]:
                    return 409, {"message": "Precondition failed: UID mismatch on PATCH"}
                if "resourceVersion" in req_meta and req_meta["resourceVersion"] != meta["resourceVersion"]:
                    return 409, {"message": "Conflict: resourceVersion mismatch on PATCH"}
            new = merge_patch(obj, body)
            new["metadata"] = {**meta, **new.get("metadata", {})}
            return 200, copy.deepcopy(self._put(key, new))
        if method == "PUT" and sub in ("approval", "status"):
            meta = obj["metadata"]
            req_meta = (body or {}).get("metadata") if isinstance(body, dict) else None
            if isinstance(req_meta, dict):
                if "uid" in req_meta and req_meta["uid"] != meta["uid"]:
                    return 409, {"message": f"Precondition failed: UID mismatch on PUT /{sub}"}
                if "resourceVersion" in req_meta and req_meta["resourceVersion"] != meta["resourceVersion"]:
                    return 409, {"message": f"Conflict: resourceVersion mismatch on PUT /{sub}"}
            obj["status"] = copy.deepcopy(body.get("status", {}))
            return 200, copy.deepcopy(self._put(key, obj))
        if method == "DELETE" and sub is None:
            want = ((body or {}).get("preconditions") or {}).get("uid")
            if want and want != obj["metadata"]["uid"]:
                return 409, {"message": "Precondition failed: UID"}
            if self.delete_409_same_uid_count.get(resource, 0) > 0:
                self.delete_409_same_uid_count[resource] -= 1
                return 409, {"message": "Conflict: transient resourceVersion conflict"}
            if resource in self.delete_202_remaining:
                rem = self.delete_202_remaining[resource]
                self._terminating[key] = rem
                return 202, {"kind": "Status", "status": "Accepted"}
            if self.pv_protection and resource == "persistentvolumes" and self._pv_claimed(key[2]):
                self._pv_releasing.add(key)
                obj["metadata"]["deletionTimestamp"] = "2026-01-02T03:04:05Z"
                obj["metadata"]["finalizers"] = ["kubernetes.io/pv-protection"]
                return 200, copy.deepcopy(obj)
            self._delete_key(key)
            return 200, {"kind": "Status", "status": "Success"}
        return 405, {"message": f"{method} {path} not allowed"}


def _fmt_labels(labels: tuple[tuple[str, str], ...]) -> str:
    def esc(v: str) -> str:
        return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

    return ",".join(f'{k}="{esc(v)}"' for k, v in labels)


def render_object(resource: str, ns: str | None, name: str, obj: dict[str, Any],
                  hide: set[str]) -> list[str]:
    info = mod.RESOURCES[resource]
    base = mod.object_labels(resource, name, ns)
    spec = obj.get("spec") or {}
    lines: list[str] = []

    def emit(family: str, value: float, extra: tuple[tuple[str, str], ...] = ()) -> None:
        if family in hide:
            return
        labels = tuple(sorted(base + extra))
        lines.append(f"{family}{{{_fmt_labels(labels)}}} {value:g}")

    for family in info.families:
        if family == "kube_namespace_status_phase":
            phase = (obj.get("status") or {}).get("phase", "Active")
            emit(family, 1 if phase == "Active" else 0, (("phase", "Active"),))
            emit(family, 1 if phase == "Terminating" else 0, (("phase", "Terminating"),))
        elif family == "kube_certificatesigningrequest_condition":
            conds = {c.get("type") for c in (obj.get("status") or {}).get("conditions", [])}
            for cond, typ in (("approved", "Approved"), ("denied", "Denied"), ("failed", "Failed")):
                emit(family, 1 if typ in conds else 0, (("condition", cond),))
        elif family in ("kube_deployment_spec_replicas", "kube_statefulset_replicas"):
            emit(family, spec.get("replicas", 1))
        elif family == "kube_horizontalpodautoscaler_spec_max_replicas":
            emit(family, spec.get("maxReplicas", 0))
        elif family == "kube_job_spec_parallelism":
            emit(family, spec.get("parallelism", 1))
        elif family in ("kube_cronjob_spec_suspend", "kube_node_spec_unschedulable"):
            emit(family, 1 if spec.get("suspend" if "cronjob" in family else "unschedulable") else 0)
        elif family == "kube_configmap_metadata_resource_version":
            emit(family, float(obj["metadata"]["resourceVersion"]))
        elif family == "kube_resourcequota":
            # Faithfully match stock KSM v2.20.0: emit nothing unless status.hard/used are populated.
            status = obj.get("status") or {}
            for kind in ("hard", "used"):
                entries = status.get(kind) or {}
                if isinstance(entries, dict):
                    for res_name, raw_val in sorted(entries.items()):
                        emit(family, _parse_k8s_quantity(str(raw_val)), (("resource", res_name), ("type", kind)))
        else:
            emit(family, 1)
    return lines


class FakeKsm:
    """Renders /metrics and /telemetry from a FakeApi store, with fault injection."""

    def __init__(
        self,
        label: str,
        api: FakeApi,
        *,
        list_errors: dict[str, float] | None = None,
        watch_errors: dict[str, float] | None = None,
        drop_types: tuple[str, ...] = (),
        hide: tuple[str, ...] = (),
        freeze: bool = False,
        ignore_updates: bool | tuple[str, ...] = False,
        ignore_deletes: bool = False,
        die_after: int | None = None,
        log: str = "",
        log_error: str | None = None,
        malformed: bool = False,
        build_version: str | None = None,
        watchlist: bool = False,
        stale_configmap_rv: str | None = None,
        split_delete_scrapes: bool = False,
        stop_result: dict[str, Any] | None = None,
    ) -> None:
        self.label = label
        self.api = api
        self.list_errors = list_errors or {}
        self.watch_errors = watch_errors or {}
        self.drop_types = set(drop_types)
        self.hide = set(hide)
        self.freeze = freeze
        self.ignore_updates = ignore_updates
        self.ignore_deletes = ignore_deletes
        self.die_after = die_after
        self.log = log
        self.log_error = log_error
        self.malformed = malformed
        self.watchlist = watchlist
        self.stale_configmap_rv = stale_configmap_rv
        self.split_delete_scrapes = split_delete_scrapes
        self.stop_result = stop_result
        self.build_version = PIN["version"] if build_version is None else build_version
        self.cache: dict[Any, dict[str, Any]] = copy.deepcopy(api.store)
        self.scrapes = 0
        self._split_delete_phase_calls = 0
        self.stopped = False

    def alive(self) -> bool:
        return not self.stopped and (self.die_after is None or self.scrapes < self.die_after)

    def _refresh(self) -> None:
        if self.freeze:
            return
        for key, obj in self.api.store.items():
            stale = self.ignore_updates is True or (isinstance(self.ignore_updates, tuple) and key[0] in self.ignore_updates)
            if stale and key in self.cache:
                continue
            self.cache[key] = copy.deepcopy(obj)
        if not self.ignore_deletes:
            for key in [k for k in self.cache if k not in self.api.store]:
                del self.cache[key]

    def scrape_metrics(self) -> str:
        self.scrapes += 1
        if self.malformed:
            return 'kube_pod_info{pod="x" 1\n'
        # Fault for P1-3: once deletions happen on the API server, return an empty
        # scrape on odd calls and the pre-delete full cache (including deleted objects!)
        # on even calls. A harness that checks absence and presence on two separate
        # scrapes would falsely pass!
        if self.split_delete_scrapes and any(k not in self.api.store for k in self.cache):
            self._split_delete_phase_calls += 1
            if self._split_delete_phase_calls % 2 == 1:
                return "# TYPE kube_pod_info gauge\n"
            # Even call: return full pre-delete cache (still containing deleted objects!)
            out = ["# HELP kube_pod_info Information about pod.", "# TYPE kube_pod_info gauge"]
            for (resource, ns, name), obj in sorted(
                self.cache.items(), key=lambda kv: (kv[0][0], kv[0][1] or "", kv[0][2])
            ):
                out += render_object(resource, ns, name, obj, self.hide)
            return "\n".join(out) + "\n"
        self._refresh()
        out = ["# HELP kube_pod_info Information about pod.", "# TYPE kube_pod_info gauge"]
        for (resource, ns, name), obj in sorted(self.cache.items(), key=lambda kv: (kv[0][0], kv[0][1] or "", kv[0][2])):
            if resource == "configmaps" and self.stale_configmap_rv is not None:
                obj = copy.deepcopy(obj)
                obj["metadata"]["resourceVersion"] = self.stale_configmap_rv
            out += render_object(resource, ns, name, obj, self.hide)
        return "\n".join(out) + "\n"

    def scrape_telemetry(self) -> str:
        self.scrapes += 1
        out = ["# TYPE kube_state_metrics_list_total counter", "# TYPE kube_state_metrics_watch_total counter"]
        for typ in sorted(set(TYPES.values()) | set(self.list_errors) | set(self.watch_errors)):
            if typ in self.drop_types:
                continue
            if not self.watchlist or self.list_errors.get(typ):
                # Streaming WatchList (client-go default) never LISTs unless a watch fails.
                out.append(f'kube_state_metrics_list_total{{resource="{typ}",result="success"}} {0 if self.watchlist else 1}')
                out.append(f'kube_state_metrics_list_total{{resource="{typ}",result="error"}} {self.list_errors.get(typ, 0):g}')
            out.append(f'kube_state_metrics_watch_total{{resource="{typ}",result="success"}} 3')
            out.append(f'kube_state_metrics_watch_total{{resource="{typ}",result="error"}} {self.watch_errors.get(typ, 0):g}')
        out.append(f'kube_state_metrics_build_info{{version="{self.build_version}",goversion="go1.26.6"}} 1')
        return "\n".join(out) + "\n"

    def log_text(self) -> str:
        return self.log

    def scan_log(self, limit: int = 20) -> list[str]:
        if self.log_error is not None:
            raise OSError(self.log_error)
        return mod.scan_ksm_log(self.log, limit=limit)

    def stop(self) -> dict[str, Any]:
        self.stopped = True
        if self.stop_result is not None:
            return dict(self.stop_result)
        return {"stopped": True, "ok": True, "signal": "SIGTERM", "graceful": True}


class FakeServer:
    def __init__(self, workdir: pathlib.Path) -> None:
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.up = True
        self.returncode: int | None = None


class FakeDeps:
    def __init__(
        self,
        api: FakeApi,
        tmp_base: str,
        *,
        ksm_opts: dict[str, dict[str, Any]] | None = None,
        help_resources: list[str] | None = None,
        version_text: str | None = None,
        server_stop_ok: bool = True,
        server_stop_result: dict[str, Any] | None = None,
        server_crash_rc_on_teardown: int | None = None,
        harness: types.ModuleType = mod,
    ) -> None:
        self.api = api
        self.tmp_base = tmp_base
        self.harness = harness
        self.ksm_opts = ksm_opts or {}
        self.help_resources = sorted(TYPES) if help_resources is None else help_resources
        self.version_text = version_text or f"kube-state-metrics, version {PIN['version']} (branch: , revision: unknown)\n"
        self.server_stop_ok = server_stop_ok
        self.server_stop_result = server_stop_result
        self.server_crash_rc_on_teardown = server_crash_rc_on_teardown
        self.now = 0.0
        self.ksms: list[FakeKsm] = []
        self.server: FakeServer | None = None
        self.workdirs: list[pathlib.Path] = []
        self.workdir_pins: list[mod.PinnedWorkdir] = []
        self.binary_execs: list[tuple[str, pathlib.Path]] = []
        self.ksm_kubeconfigs: list[tuple[str, Any]] = []
        self._server_alive_checks = 0

    def sleep(self, seconds: float) -> None:
        self.now += max(seconds, 0.25)

    def monotonic(self) -> float:
        self.now += 0.001
        return self.now

    def ensure_ksm_binary(
        self,
        cfg: Any,
        versions: dict[str, Any],
        workdir: pathlib.Path,
        *,
        on_sealed: Callable[[Any], None] | None = None,
    ) -> tuple[pathlib.Path, dict[str, Any]]:
        run_bin = workdir / "bin" / "kube-state-metrics-run"
        run_bin.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(run_bin.parent, 0o700)
        if on_sealed is not None:
            on_sealed(run_bin)
        return run_bin, {"version": PIN["version"], "source": "fake", "path": str(run_bin)}

    def ksm_self_report(self, binary: pathlib.Path) -> dict[str, Any]:
        self.binary_execs.append(("self_report", binary))
        help_text = (
            "      --port int     Port to expose metrics on. (default 8080)\n"
            "      --resources string   Comma-separated list of resources to be enabled. "
            f'Defaults to "{",".join(self.help_resources)}"\n'
        )
        return {"version_text": self.version_text, "help_text": help_text}

    def make_workdir(self, cfg: Any) -> Any:
        pin = self.harness.make_workdir(self.tmp_base)
        self.workdir_pins.append(pin)
        self.workdirs.append(pin.path)
        return pin

    def remove_workdir(self, pin: Any) -> dict[str, Any]:
        return self.harness.remove_workdir(pin)

    def start_server(
        self,
        cfg: Any,
        workdir: pathlib.Path,
        *,
        on_spawn: Callable[[FakeServer], None] | None = None,
    ) -> FakeServer:
        self.server = FakeServer(workdir)
        if on_spawn is not None:
            on_spawn(self.server)
        return self.server

    def stop_server(self, server: FakeServer) -> dict[str, Any]:
        server.up = False
        if self.server_stop_result is not None:
            return dict(self.server_stop_result)
        if self.server_crash_rc_on_teardown is not None:
            return {
                "stopped": True,
                "already_exited": True,
                "returncode": self.server_crash_rc_on_teardown,
                "ok": False,
                "error": f"process already exited before shutdown (rc={self.server_crash_rc_on_teardown})",
            }
        return {"stopped": self.server_stop_ok, "ok": self.server_stop_ok, "signal": "SIGTERM", "graceful": True}

    def server_alive(self, server: FakeServer) -> bool:
        self._server_alive_checks += 1
        # Simulate a server that stays alive during startup (check #1) and crashes
        # before teardown (subsequent checks).
        if self.server_crash_rc_on_teardown is not None and self._server_alive_checks > 1:
            server.up = False
            server.returncode = self.server_crash_rc_on_teardown
        return server.up

    def server_log(self, server: FakeServer) -> str:
        return ""

    def connect(self, kubeconfig: pathlib.Path, workdir: pathlib.Path, cfg: Any) -> FakeApi:
        return self.api

    def make_csr_pem(self, workdir: pathlib.Path, common_name: str) -> str:
        return FAKE_CSR

    def start_ksm(
        self,
        binary: pathlib.Path,
        kubeconfig: pathlib.Path,
        workdir: pathlib.Path,
        label: str,
        cfg: Any,
        *,
        on_spawn: Callable[[FakeKsm], None] | None = None,
    ) -> FakeKsm:
        self.binary_execs.append((f"ksm:{label}", binary))
        if isinstance(kubeconfig, self.harness.SealedKubeconfig):
            kubeconfig.verify()  # what the real launcher checks before passing the FD
        self.ksm_kubeconfigs.append((label, kubeconfig))
        ksm = FakeKsm(label, self.api, **self.ksm_opts.get(label, {}))
        self.ksms.append(ksm)
        if on_spawn is not None:
            on_spawn(ksm)
        return ksm


def fast_cfg(owned: bool = True, **kw: Any) -> mod.GateConfig:
    base = dict(
        bin_dir="/nonexistent/bin" if owned else None,
        kubeconfig=None if owned else "/nonexistent/kubeconfig",
        startup_timeout=5.0,
        sync_timeout=5.0,
        converge_timeout=5.0,
        poll_interval=0.5,
        run_token="t0k3n",
    )
    base.update(kw)
    return mod.GateConfig(**base)


class TmpCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rk-ksm-unit-")
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()


# ---------------------------------------------------------------------------
# Prometheus exposition parsing
# ---------------------------------------------------------------------------


class ExpositionParsing(unittest.TestCase):
    def test_parses_types_labels_and_values(self) -> None:
        text = (
            "# HELP kube_pod_info Information about pod.\n"
            "# TYPE kube_pod_info gauge\n"
            'kube_pod_info{namespace="ns",pod="p"} 1\n'
            "\n"
            "# TYPE up gauge\n"
            "up 0 1700000000000\n"
            'kube_x{a="1" , b = "2"} 1.767323045e+09\n'
            "kube_empty{} 3\n"
            "# EOF\n"
        )
        expo = mod.parse_exposition(text)
        self.assertEqual(expo.types, {"kube_pod_info": "gauge", "up": "gauge"})
        self.assertEqual(len(expo.samples), 4)
        self.assertEqual(expo.find("kube_pod_info", (("pod", "p"),))[0].value, 1.0)
        self.assertEqual(expo.family("up")[0].value, 0.0)
        self.assertEqual(expo.find("kube_x", (("a", "1"), ("b", "2")))[0].value, 1767323045.0)
        self.assertEqual(expo.family("kube_empty")[0].labels, ())
        self.assertEqual(expo.names(), {"kube_pod_info", "up", "kube_x", "kube_empty"})

    def test_label_escapes_and_separators_inside_values(self) -> None:
        expo = mod.parse_exposition('m{a="x\\"y",b="c\\\\d",c="l1\\nl2",d="{,}= "} 2\n')
        s = expo.samples[0]
        self.assertEqual(s.label("a"), 'x"y')
        self.assertEqual(s.label("b"), "c\\d")
        self.assertEqual(s.label("c"), "l1\nl2")
        self.assertEqual(s.label("d"), "{,}= ")
        self.assertIsNone(s.label("missing"))

    def test_special_values(self) -> None:
        expo = mod.parse_exposition("a +Inf\nb -Inf\nc NaN\nd Inf\ne -0.5\nf .5e-3\n")
        vals = {s.name: s.value for s in expo.samples}
        self.assertEqual(vals["a"], math.inf)
        self.assertEqual(vals["b"], -math.inf)
        self.assertTrue(math.isnan(vals["c"]))
        self.assertEqual(vals["d"], math.inf)
        self.assertEqual(vals["e"], -0.5)
        self.assertAlmostEqual(vals["f"], 0.0005)

    def test_malformed_lines_are_rejected(self) -> None:
        bad = [
            'm{a="x" 1',
            'm{a="x} 1',
            'm{a="\\q"} 1',
            'm{a="1",a="2"} 1',
            'm{a="1" b="2"} 1',
            "m{1a=\"x\"} 1",
            "m",
            "m{}",
            "m 1 2 3",
            "m nan",
            "m 1 notatimestamp",
            "9metric 1",
            "m{a=x} 1",
            "m{a\"x\"} 1",
        ]
        for line in bad:
            with self.subTest(line=line):
                with self.assertRaises(mod.ExpositionError):
                    mod.parse_exposition(line + "\n")

    def test_malformed_type_comment(self) -> None:
        with self.assertRaises(mod.ExpositionError):
            mod.parse_exposition("# TYPE onlyname\n")

    def test_comments_and_help_are_ignored(self) -> None:
        expo = mod.parse_exposition("# just a comment\n# HELP m some help {with} \"quotes\"\nm 1\n")
        self.assertEqual(len(expo.samples), 1)

    def test_sample_matching(self) -> None:
        s = mod.Sample("kube_pod_info", (("namespace", "a"), ("pod", "p")), 1.0)
        self.assertTrue(s.matches("kube_pod_info", (("pod", "p"),)))
        self.assertFalse(s.matches("kube_pod_info", (("pod", "q"),)))
        self.assertFalse(s.matches("kube_pod_created", (("pod", "p"),)))


# ---------------------------------------------------------------------------
# /telemetry reflector outcomes
# ---------------------------------------------------------------------------


def telemetry_text(list_errors: dict[str, float] | None = None, watch_errors: dict[str, float] | None = None,
                   drop: tuple[str, ...] = (), no_watch: bool = False, extra: str = "", watchlist: bool = False) -> str:
    api = FakeApi()
    ksm = FakeKsm("t", api, list_errors=list_errors, watch_errors=watch_errors, drop_types=drop, watchlist=watchlist)
    text = ksm.scrape_telemetry()
    if no_watch:
        text = "\n".join(l for l in text.splitlines() if "watch_total" not in l) + "\n"
    return text + extra


class TelemetryAnalysis(unittest.TestCase):
    def analyze(self, text: str) -> dict[str, Any]:
        return mod.analyze_telemetry(mod.parse_exposition(text), TYPES)

    def test_clean_telemetry_has_no_errors_or_pending(self) -> None:
        res = self.analyze(telemetry_text())
        self.assertEqual(res["errors"], [])
        self.assertEqual(res["pending"], [])
        self.assertEqual(len(res["resources"]), 32)
        self.assertEqual(res["resources"]["*v1.Pod"]["watch_success"], 3)
        self.assertEqual(res["unexpected_resources"], [])
        self.assertEqual(set(res["sync_mode"].values()), {"list+watch"})

    def test_watchlist_sync_without_any_list_samples(self) -> None:
        text = telemetry_text(watchlist=True)
        self.assertEqual(mod.parse_exposition(text).family("kube_state_metrics_list_total"), [])
        res = self.analyze(text)
        self.assertEqual((res["errors"], res["pending"]), ([], []))
        self.assertEqual(set(res["sync_mode"].values()), {"watch-list"})
        self.assertEqual(len(res["sync_mode"]), 32)

    def test_watchlist_fallback_list_error_fails(self) -> None:
        res = self.analyze(telemetry_text(watchlist=True, list_errors={"*v1.StorageClass": 4},
                                          watch_errors={"*v1.StorageClass": 4}))
        self.assertEqual(len(res["errors"]), 2)

    def test_single_list_error_fails(self) -> None:
        res = self.analyze(telemetry_text(list_errors={"*v1.Pod": 1}))
        self.assertEqual(len(res["errors"]), 1)
        self.assertIn('*v1.Pod: kube_state_metrics_list_total{result="error"} = 1', res["errors"][0])

    def test_single_watch_error_fails(self) -> None:
        res = self.analyze(telemetry_text(watch_errors={"*v2.HorizontalPodAutoscaler": 1}))
        self.assertEqual(len(res["errors"]), 1)
        self.assertIn("watch_total", res["errors"][0])

    def test_errors_on_every_resource_are_all_reported(self) -> None:
        res = self.analyze(telemetry_text(list_errors={t: 2 for t in TYPES.values()},
                                          watch_errors={t: 1 for t in TYPES.values()}))
        self.assertEqual(len(res["errors"]), 64)

    def test_error_on_resource_outside_default_set_still_fails(self) -> None:
        res = self.analyze(telemetry_text(list_errors={"*v1.Gadget": 1}))
        self.assertEqual(len(res["errors"]), 1)
        self.assertEqual(res["unexpected_resources"], ["*v1.Gadget"])

    def test_nan_and_negative_error_values_fail(self) -> None:
        for val in ("NaN", "-1"):
            with self.subTest(val=val):
                extra = f'kube_state_metrics_list_total{{resource="*v1.Pod",result="error"}} {val}\n'
                text = "\n".join(l for l in telemetry_text().splitlines()
                                 if 'resource="*v1.Pod",result="error"' not in l or "watch" in l) + "\n" + extra
                self.assertEqual(len(self.analyze(text)["errors"]), 1)

    def test_missing_collector_is_pending(self) -> None:
        res = self.analyze(telemetry_text(drop=("*v1.Lease",)))
        self.assertEqual(res["errors"], [])
        self.assertEqual(res["pending"], ["leases (*v1.Lease): no successful watch"])
        self.assertNotIn("leases", res["sync_mode"])

    def test_list_success_alone_is_not_synced(self) -> None:
        res = self.analyze(telemetry_text(no_watch=True))
        self.assertIn("telemetry family kube_state_metrics_watch_total not exposed yet", res["pending"])
        self.assertEqual(len(res["pending"]), 33)

    def test_empty_telemetry_is_pending_not_passing(self) -> None:
        res = self.analyze("")
        self.assertTrue(res["pending"])
        self.assertEqual(res["errors"], [])

    def test_malformed_telemetry_labels_are_errors(self) -> None:
        res = self.analyze(telemetry_text(extra='kube_state_metrics_list_total{result="error"} 0\n'
                                                'kube_state_metrics_watch_total{resource="*v1.Pod",result="weird"} 1\n'))
        self.assertEqual(len(res["errors"]), 2)

    def test_build_info_version(self) -> None:
        expo = mod.parse_exposition(telemetry_text())
        self.assertEqual(mod.build_info_version(expo), PIN["version"])
        self.assertIsNone(mod.build_info_version(mod.parse_exposition("x 1\n")))

    def test_ksm_log_scan(self) -> None:
        log = (
            'I1205 server.go:1] Started metrics server\n'
            'W1205 reflector.go:569] failed to list *v1.Pod: the server could not find the requested resource\n'
            'E1205 reflector.go:166] "Unhandled Error" err="Failed to watch *v1.Lease"\n'
        )
        hits = mod.scan_ksm_log(log)
        self.assertEqual(len(hits), 2)
        self.assertEqual(mod.scan_ksm_log("I1205 all good\nI1205 Started\n"), [])
        self.assertEqual(len(mod.scan_ksm_log("Failed to list x\n" * 50, limit=3)), 3)


# ---------------------------------------------------------------------------
# Expectations
# ---------------------------------------------------------------------------


class Expectations(unittest.TestCase):
    def test_unmet_present_and_value_checks(self) -> None:
        expo = mod.parse_exposition(
            'kube_deployment_spec_replicas{deployment="web",namespace="n"} 2\n'
            'kube_pod_info{namespace="n",pod="p",node="x"} 1\n'
        )
        ok = mod.Expectation("pods", "kube_pod_info", (("namespace", "n"), ("pod", "p")))
        val_ok = mod.Expectation("deployments", "kube_deployment_spec_replicas",
                                 (("deployment", "web"), ("namespace", "n")), 2)
        val_bad = mod.Expectation("deployments", "kube_deployment_spec_replicas",
                                  (("deployment", "web"), ("namespace", "n")), 3)
        missing = mod.Expectation("services", "kube_service_info", (("namespace", "n"), ("service", "web")))
        self.assertEqual(mod.unmet_expectations(expo, [ok, val_ok]), [])
        unmet = mod.unmet_expectations(expo, [val_bad, missing])
        self.assertEqual(len(unmet), 2)
        self.assertIn("== 3 (got 2)", unmet[0])
        self.assertTrue(unmet[1].startswith("missing kube_service_info"))
        self.assertEqual(mod.present_expectations(expo, [missing]), [])
        self.assertEqual(len(mod.present_expectations(expo, [ok])), 1)

    def test_describe(self) -> None:
        e = mod.Expectation("jobs", "kube_job_info", (("job_name", "m"), ("namespace", "n")), 1)
        self.assertEqual(e.describe(), 'kube_job_info{job_name="m",namespace="n"} == 1')


# ---------------------------------------------------------------------------
# kube-state-metrics argv / defaults
# ---------------------------------------------------------------------------


class KsmArgv(unittest.TestCase):
    def test_default_argv_enables_every_collector(self) -> None:
        argv = mod.build_ksm_argv("/bin/ksm", "/k/admin.kubeconfig", 18080, 18081)
        self.assertEqual(argv[0], "/bin/ksm")
        flags = {a.split("=", 1)[0] for a in argv[1:]}
        self.assertFalse(flags & set(mod.FORBIDDEN_KSM_FLAGS))
        self.assertIn("--host=127.0.0.1", argv)
        self.assertIn("--telemetry-host=127.0.0.1", argv)
        self.assertIn("--port=18080", argv)
        self.assertIn("--telemetry-port=18081", argv)

    def test_collector_disabling_flags_are_refused(self) -> None:
        for flag in mod.FORBIDDEN_KSM_FLAGS:
            for form in ([f"{flag}=pods"], [flag, "pods"]):
                with self.subTest(form=form):
                    with self.assertRaises(mod.GateError):
                        mod.validate_ksm_argv(["/bin/ksm", *form])

    def test_parse_help_default_resources(self) -> None:
        help_text = FakeDeps(FakeApi(), "/tmp").ksm_self_report(pathlib.Path("x"))["help_text"]
        self.assertEqual(sorted(mod.parse_ksm_help_default_resources(help_text)), sorted(TYPES))
        with self.assertRaises(mod.GateError):
            mod.parse_ksm_help_default_resources("--port int  no resources here\n")


# ---------------------------------------------------------------------------
# versions.json / platform
# ---------------------------------------------------------------------------


class VersionsPin(TmpCase):
    def test_pin_is_complete_and_consistent(self) -> None:
        self.assertRegex(PIN["version"], r"^v2\.\d+\.\d+$")
        self.assertEqual(PIN["image"], "registry.k8s.io/kube-state-metrics/kube-state-metrics")
        self.assertRegex(PIN["index_digest"], mod.SHA256_DIGEST_RE)
        for plat in ("linux/amd64", "linux/arm64"):
            entry = PIN["platforms"][plat]
            self.assertRegex(entry["binary_sha256"], mod.SHA256_HEX_RE)
            self.assertRegex(entry["layer_digest"], mod.SHA256_DIGEST_RE)
        digests = [e["manifest_digest"] for e in PIN["platforms"].values()]
        self.assertEqual(len(digests), len(set(digests)))
        self.assertEqual(PIN["go_module"]["version"], PIN["version"])
        self.assertEqual(VERSIONS["rustkube_identity"], {"compiler": "rustc", "gitCommit": "rustkube"})

    def test_default_resources_match_harness_catalog(self) -> None:
        self.assertEqual(set(TYPES), set(mod.RESOURCES))
        self.assertEqual(len(TYPES), 32)
        for name, typ in TYPES.items():
            self.assertRegex(typ, r"^\*v[12]\.[A-Z][A-Za-z]+$", name)

    def test_validation_rejects_broken_pins(self) -> None:
        cases: list[Callable[[dict[str, Any]], None]] = [
            lambda d: d["kube-state-metrics"].update(version="2.20"),
            lambda d: d["kube-state-metrics"].update(index_digest="sha256:abc"),
            lambda d: d["kube-state-metrics"].update(registry="http://registry.k8s.io"),
            lambda d: d["kube-state-metrics"]["platforms"]["linux/amd64"].update(binary_sha256="xyz"),
            lambda d: d["kube-state-metrics"]["platforms"]["linux/amd64"].update(layer_size=0),
            lambda d: d["kube-state-metrics"].update(default_resources={}),
            lambda d: d.update(rustkube_identity={"compiler": "gc", "gitCommit": "rustkube"}),
            lambda d: d.pop("kube-state-metrics"),
        ]
        for i, mutate in enumerate(cases):
            with self.subTest(case=i):
                data = copy.deepcopy(VERSIONS)
                mutate(data)
                with self.assertRaises(mod.GateError):
                    mod.validate_versions(data)
        bad = self.tmp / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        with self.assertRaises(mod.GateError):
            mod.load_versions(bad)

    def test_host_platform(self) -> None:
        self.assertEqual(mod.host_platform("Linux", "x86_64"), "linux/amd64")
        self.assertEqual(mod.host_platform("Linux", "aarch64"), "linux/arm64")
        with self.assertRaises(mod.GateError):
            mod.host_platform("Darwin", "arm64")
        with self.assertRaises(mod.GateError):
            mod.host_platform("Linux", "riscv64")


# ---------------------------------------------------------------------------
# Identity / kubeconfig / loopback
# ---------------------------------------------------------------------------


class TargetIdentity(TmpCase):
    def test_rustkube_identity_is_accepted(self) -> None:
        ident = mod.verify_rustkube_identity(RUSTKUBE_VERSION, VERSIONS["rustkube_identity"])
        self.assertEqual(ident["gitCommit"], "rustkube")
        self.assertEqual(ident["compiler"], "rustc")

    def test_non_rustkube_targets_are_refused(self) -> None:
        for bad in (UPSTREAM_VERSION, {**RUSTKUBE_VERSION, "compiler": "gc"},
                    {**RUSTKUBE_VERSION, "gitCommit": "abc"}, {"major": "1"}, [], "rustkube", None):
            with self.subTest(bad=bad):
                with self.assertRaises(mod.TargetRefusedError):
                    mod.verify_rustkube_identity(bad, VERSIONS["rustkube_identity"])

    def test_kubeconfig_inline_data(self) -> None:
        ca = base64.b64encode(b"CA PEM").decode()
        text = kc_doc(
            "    certificate-authority-data: " + ca + "\n    server: https://127.0.0.1:16443\n",
            "    client-certificate-data: " + base64.b64encode(b"CERT").decode() + "\n"
            "    client-key-data: " + base64.b64encode(b"KEY").decode() + "\n",
        )
        info = mod.parse_kubeconfig_text(text, self.tmp)
        self.assertEqual((info.host, info.port), ("127.0.0.1", 16443))
        self.assertEqual(info.ca_pem, b"CA PEM")
        self.assertEqual(info.client_cert_pem, b"CERT")
        self.assertEqual(info.client_key_pem, b"KEY")
        self.assertIsNone(info.token)
        self.assertFalse(info.insecure)

    def test_kubeconfig_file_refs_token_quotes_and_ipv6(self) -> None:
        (self.tmp / "ca.crt").write_bytes(b"FILE CA")
        text = kc_doc('    certificate-authority: "ca.crt"\n    server: "https://[::1]:7443"\n', '    token: "abc.def"\n')
        info = mod.parse_kubeconfig_text(text, self.tmp)
        self.assertEqual((info.host, info.port), ("::1", 7443))
        self.assertEqual(info.ca_pem, b"FILE CA")
        self.assertEqual(info.token, "abc.def")

    def test_kubeconfig_preserves_url_path_prefix(self) -> None:
        text = kc_doc("    server: https://127.0.0.1:6443/clusters/review/\n")
        info = mod.parse_kubeconfig_text(text, self.tmp)
        self.assertEqual((info.host, info.port, info.base_path), ("127.0.0.1", 6443, "/clusters/review"))
        kc = self.tmp / "kc-prefix"
        kc.write_text(kc_doc("    server: https://127.0.0.1:6443/clusters/review\n"), encoding="utf-8")
        api = mod.RealDeps().connect(kc, self.tmp, fast_cfg(owned=False))
        self.assertEqual(api.base_path, "/clusters/review")
        self.assertEqual(api.full_path("/version"), "/clusters/review/version")
        self.assertEqual(api.full_path("/api/v1/nodes"), "/clusters/review/api/v1/nodes")
        seen_paths: list[str] = []

        class _FakeConn:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def request(self, method: str, path: str, body: Any = None, headers: Any = None) -> None:
                seen_paths.append(f"{method} {path}")

            def getresponse(self) -> Any:
                resp = mock.MagicMock()
                resp.status = 200
                resp.read.return_value = b"{}"
                return resp

            def close(self) -> None:
                pass

        with mock.patch("http.client.HTTPSConnection", _FakeConn):
            api.request("GET", "/version")
            api.request("GET", "/api/v1/nodes")
        self.assertEqual(seen_paths, ["GET /clusters/review/version", "GET /clusters/review/api/v1/nodes"])

    def test_kubeconfig_rejections(self) -> None:
        for text in (
            "clusters: []\n",
            kc_doc("    server: http://127.0.0.1:8080\n"),
            kc_doc("    server: https://127.0.0.1:6443/clusters/review?bad=1\n"),
            kc_doc("    server: https://127.0.0.1:6443/clusters/review#frag\n"),
            kc_doc("    server: https://127.0.0.1:1\n    server: https://127.0.0.2:2\n"),
            kc_doc("    server: https://127.0.0.1:1\n    certificate-authority-data: !!notbase64\n"),
            kc_doc("    server: https://127.0.0.1:1\n    certificate-authority-data: not*base64\n"),
            kc_doc(user="    client-key: missing.key\n"),
        ):
            with self.subTest(text=text):
                with self.assertRaises(mod.GateError):
                    mod.parse_kubeconfig_text(text, self.tmp)

    def test_loopback_detection(self) -> None:
        for host in ("127.0.0.1", "127.1.2.3", "::1", "[::1]", "localhost"):
            self.assertTrue(mod.is_loopback_host(host), host)
        for host in ("10.0.0.1", "192.0.2.1", "example.invalid", "0.0.0.0", "::"):
            self.assertFalse(mod.is_loopback_host(host), host)

    def test_real_connect_refuses_non_loopback_without_opt_in(self) -> None:
        kc = self.tmp / "kc"
        kc.write_text(kc_doc("    server: https://192.0.2.10:6443\n"), encoding="utf-8")
        with self.assertRaises(mod.TargetRefusedError):
            mod.RealDeps().connect(kc, self.tmp, fast_cfg(owned=False))
        api = mod.RealDeps().connect(kc, self.tmp, fast_cfg(owned=False, allow_non_loopback=True))
        self.assertEqual((api.host, api.port), ("192.0.2.10", 6443))

    def test_client_cert_without_key_is_rejected(self) -> None:
        info = mod.KubeconfigInfo("https://127.0.0.1:1", "127.0.0.1", 1, None, b"CERT", None, None, False)
        with self.assertRaises(mod.GateError):
            mod.build_ssl_context(info, self.tmp / "tls")

    # -- Astra R2 P1-6: one pinned route for the harness client and both KSM processes ---

    def test_r2_p1_6_unsupported_routing_and_auth_options_are_refused(self) -> None:
        for extra in (
            "    proxy-url: http://proxy.example:3128\n",
            '    "proxy-url": "socks5://127.0.0.1:1080"\n',
            "    tls-server-name: other.example\n",
            "    exec:\n      command: get-token\n",
            "    auth-provider:\n      name: oidc\n",
            "    tokenFile: /var/run/token\n",
            "    as: someone-else\n",
            "    as-groups:\n    - system:masters\n",
            "    username: admin\n    password: hunter2\n",
        ):
            with self.subTest(extra=extra):
                with self.assertRaises(mod.GateError):
                    mod.parse_kubeconfig_text(kc_doc(user="    token: tok\n" + extra), self.tmp)
                with self.assertRaises(mod.GateError):
                    mod.parse_kubeconfig_text(kc_doc("    server: https://127.0.0.1:6443\n" + extra), self.tmp)
        # Plain names that merely contain those words stay accepted.
        named = (kc_doc().replace("current-context: rk", "current-context: exec")
                 .replace("- name: rk\n  context:", "- name: exec\n  context:")
                 .replace("    user: admin\n", "    user: admin\n    namespace: as\n"))
        ok = mod.parse_kubeconfig_text(named, self.tmp)
        self.assertEqual(ok.token, "tok")

    def test_r2_p1_6_ksm_env_drops_proxy_and_kubeconfig_vars(self) -> None:
        env = mod.build_ksm_env({
            "PATH": "/bin", "HOME": "/h", "KUBECONFIG": "/other", "HTTPS_PROXY": "http://p", "https_proxy": "http://p",
            "HTTP_PROXY": "http://p", "http_proxy": "http://p", "NO_PROXY": "x", "no_proxy": "x", "ALL_PROXY": "s",
        })
        self.assertEqual(env, {"PATH": "/bin", "HOME": "/h"})

    def test_r2_p1_6_pinned_kubeconfig_carries_exactly_the_validated_target(self) -> None:
        ca, cert, key = b"CA PEM", b"CERT PEM", b"KEY PEM"
        kc = self.tmp / "kc"
        kc.write_text(
            kc_doc("    certificate-authority-data: " + base64.b64encode(ca).decode()
                   + "\n    server: https://127.0.0.1:6443/clusters/review\n",
                   "    client-certificate-data: " + base64.b64encode(cert).decode() + "\n"
                   "    client-key-data: " + base64.b64encode(key).decode() + "\n"),
            encoding="utf-8",
        )
        pin = mod.make_workdir(str(self.tmp))
        with mock.patch("ssl.SSLContext.load_cert_chain"), mock.patch("ssl.create_default_context"):
            api = mod.RealDeps().connect(kc, pin, fast_cfg(owned=False))
        self.assertIsNotNone(api.kubeconfig_info)
        self.assertEqual(sorted(os.listdir(pin.path)), [], "TLS credentials must not outlive loading")
        pf = mod.materialize_pinned_kubeconfig(api.kubeconfig_info)
        self.addCleanup(pf.close)
        self.assertEqual(sorted(os.listdir(pin.path)), [], "the KSM kubeconfig lives only in the sealed memfd")
        self.assertTrue(os.readlink(pf.proc_path()).startswith("/memfd:" + mod.KSM_KUBECONFIG_MEMFD_NAME))
        doc = json.loads(os.pread(pf.fd, 1 << 20, 0))
        self.assertEqual(len(doc["clusters"]), 1)
        self.assertEqual(len(doc["users"]), 1)
        self.assertEqual(len(doc["contexts"]), 1)
        self.assertEqual(doc["current-context"], doc["contexts"][0]["name"])
        cluster = doc["clusters"][0]["cluster"]
        user = doc["users"][0]["user"]
        self.assertEqual(cluster, {"server": "https://127.0.0.1:6443/clusters/review",
                                   "certificate-authority-data": base64.b64encode(ca).decode()})
        self.assertEqual(user, {"client-certificate-data": base64.b64encode(cert).decode(),
                                "client-key-data": base64.b64encode(key).decode()})
        # Rewriting the source kubeconfig (context switch) cannot change what KSM reads.
        kc.write_text(kc_doc("    server: https://127.0.0.9:9999\n"), encoding="utf-8")
        self.assertEqual(json.loads(os.pread(pf.fd, 1 << 20, 0)), doc)
        with self.assertRaises(mod.GateError):
            mod.materialize_pinned_kubeconfig(None)
        insecure = mod.KubeconfigInfo("https://[::1]:7443", "::1", 7443, None, None, None, "tok", True)
        idoc = json.loads(mod.render_pinned_kubeconfig(insecure))
        self.assertEqual(idoc["clusters"][0]["cluster"], {"server": "https://[::1]:7443", "insecure-skip-tls-verify": True})
        self.assertEqual(idoc["users"][0]["user"], {"token": "tok"})
        pf.close()
        self.assertTrue(mod.remove_workdir(pin)["removed"])


# ---------------------------------------------------------------------------
# Seed plan / mutations / server argv
# ---------------------------------------------------------------------------


class SeedPlan(unittest.TestCase):
    def setUp(self) -> None:
        self.run = mod.RunNames.generate("abc123")
        self.plan = mod.build_seed_plan(self.run, "node-a", FAKE_CSR)

    def test_run_names(self) -> None:
        self.assertEqual(self.run, mod.RunNames("ksm-e2e-abc123", "ksm-abc123"))
        self.assertRegex(mod.RunNames.generate().namespace, r"^ksm-e2e-[0-9a-f]{6}$")
        for bad in ("UPPER", "a/b", "x" * 13):
            with self.assertRaises(mod.GateError):
                mod.RunNames.generate(bad)

    def test_every_collector_is_covered_by_an_expectation(self) -> None:
        exps = mod.build_seed_expectations(self.plan, "node-a")
        self.assertEqual({e.resource for e in exps}, set(mod.RESOURCES))
        created = {o.resource for o in self.plan}
        self.assertEqual(created, set(mod.RESOURCES) - {"nodes"})
        keys = [e.key for e in exps]
        self.assertEqual(len(keys), len(set(keys)))
        for fam in ("kube_pod_info", "kube_deployment_status_replicas", "kube_node_info", "kube_service_info",
                    "kube_configmap_info", "kube_secret_info", "kube_job_info", "kube_statefulset_status_replicas",
                    "kube_daemonset_status_desired_number_scheduled", "kube_persistentvolumeclaim_info",
                    "kube_storageclass_info", "kube_ingress_info", "kube_horizontalpodautoscaler_info",
                    "kube_poddisruptionbudget_status_current_healthy"):
            self.assertIn(fam, {e.family for e in exps})

    def test_objects_are_scoped_to_the_run(self) -> None:
        names = set()
        for obj in self.plan:
            meta = obj.body["metadata"]
            self.assertEqual(meta["name"], obj.name)
            self.assertEqual(meta["labels"]["rustkube.io/gate"], "ksm")
            self.assertIn("apiVersion", obj.body)
            self.assertIn("kind", obj.body)
            if mod.RESOURCES[obj.resource].namespaced:
                self.assertEqual(meta["namespace"], self.run.namespace)
            else:
                self.assertNotIn("namespace", meta)
                if obj.resource != "namespaces":
                    self.assertTrue(obj.name.startswith(self.run.prefix + "-"), obj.name)
            names.add((obj.resource, obj.name))
        self.assertEqual(len(names), len(self.plan))
        self.assertEqual(self.plan[0].resource, "namespaces")

    def test_dependency_order(self) -> None:
        order = [o.resource for o in self.plan]
        for before, after in (("storageclasses", "persistentvolumes"), ("persistentvolumes", "persistentvolumeclaims"),
                              ("validatingadmissionpolicies", "validatingadmissionpolicybindings"),
                              ("mutatingadmissionpolicies", "mutatingadmissionpolicybindings")):
            self.assertLess(order.index(before), order.index(after))

    def test_no_real_hosts_or_secrets_in_seed(self) -> None:
        blob = json.dumps([o.body for o in self.plan])
        self.assertIn(mod.POD_IMAGE, blob)
        self.assertTrue(mod.POD_IMAGE.startswith("registry.example/"))
        for host in ("docker.io", "gcr.io", "quay.io", "ghcr.io"):
            self.assertNotIn(host, blob)
        csr = next(o for o in self.plan if o.resource == "certificatesigningrequests")
        self.assertEqual(base64.b64decode(csr.body["spec"]["request"]).decode(), FAKE_CSR)

    def test_webhooks_and_policies_only_target_a_nonexistent_resource(self) -> None:
        want_selector = {
            "matchLabels": {
                "kubernetes.io/metadata.name": self.run.namespace,
                mod.RUN_LABEL_KEY: self.run.prefix,
            }
        }
        ns_obj = next(o for o in self.plan if o.resource == "namespaces")
        self.assertEqual(ns_obj.body["metadata"]["labels"][mod.RUN_LABEL_KEY], self.run.prefix)
        checked_four: set[str] = set()
        for obj in self.plan:
            self.assertEqual(obj.body["metadata"]["labels"][mod.RUN_LABEL_KEY], self.run.prefix)
            if obj.resource.endswith("webhookconfigurations"):
                checked_four.add(obj.resource)
                for hook in obj.body["webhooks"]:
                    self.assertEqual(hook["rules"][0]["resources"], ["gadgets"])
                    self.assertEqual(hook["rules"][0]["scope"], "Namespaced")
                    self.assertEqual(hook["failurePolicy"], "Ignore")
                    self.assertEqual(hook["namespaceSelector"], want_selector)
            if obj.resource in ("validatingadmissionpolicies", "mutatingadmissionpolicies"):
                mc = obj.body["spec"]["matchConstraints"]
                self.assertEqual(mc["resourceRules"][0]["apiGroups"], ["ksm.example.com"])
                self.assertEqual(mc["namespaceSelector"], want_selector)
            if obj.resource in ("validatingadmissionpolicybindings", "mutatingadmissionpolicybindings"):
                checked_four.add(obj.resource)
                self.assertEqual(obj.body["spec"]["matchResources"]["namespaceSelector"], want_selector)
        self.assertEqual(
            checked_four,
            {
                "validatingwebhookconfigurations",
                "mutatingwebhookconfigurations",
                "validatingadmissionpolicybindings",
                "mutatingadmissionpolicybindings",
            },
        )

    def test_resourcequota_seed_has_status_and_faithful_fake_renderer(self) -> None:
        rq = next(o for o in self.plan if o.resource == "resourcequotas")
        self.assertIsNotNone(rq.status_body)
        self.assertIn("hard", rq.status_body)
        self.assertIn("used", rq.status_body)
        # Without status populated, faithful renderer emits kube_resourcequota_created ONLY.
        unpopulated = render_object("resourcequotas", self.run.namespace, "compute", rq.body, set())
        self.assertTrue(any(l.startswith("kube_resourcequota_created{") for l in unpopulated))
        self.assertFalse(any(l.startswith("kube_resourcequota{") for l in unpopulated))
        # With status populated, faithful renderer emits kube_resourcequota hard & used samples.
        with_status = {**rq.body, "status": rq.status_body}
        populated = render_object("resourcequotas", self.run.namespace, "compute", with_status, set())
        self.assertTrue(any('resource="pods",resourcequota="compute",type="hard"} 50' in l for l in populated))
        self.assertTrue(any('resource="pods",resourcequota="compute",type="used"} 1' in l for l in populated))

    def test_paths(self) -> None:
        self.assertEqual(mod.collection_path("pods", "n"), "/api/v1/namespaces/n/pods")
        self.assertEqual(mod.collection_path("nodes"), "/api/v1/nodes")
        self.assertEqual(mod.collection_path("horizontalpodautoscalers", "n"),
                         "/apis/autoscaling/v2/namespaces/n/horizontalpodautoscalers")
        self.assertEqual(mod.object_path("certificatesigningrequests", "c", None, "approval"),
                         "/apis/certificates.k8s.io/v1/certificatesigningrequests/c/approval")
        with self.assertRaises(mod.GateError):
            mod.collection_path("pods")

    def test_mutations(self) -> None:
        owned = mod.build_mutations(self.run, "node-a", owned=True)
        foreign = mod.build_mutations(self.run, "node-a", owned=False)
        self.assertEqual(len(owned), len(foreign) + 2)
        self.assertFalse(any(m.resource == "nodes" for m in foreign))
        for m in owned:
            self.assertTrue(m.expect is not None or m.expect_changed is not None, m.name)

    def test_deletions_are_leaf_objects_from_the_plan(self) -> None:
        dels = mod.build_deletions(self.plan)
        self.assertEqual({d.resource for d in dels}, set(mod.DELETED_RESOURCES))
        self.assertNotIn("namespaces", {d.resource for d in dels})


class ServerArgv(unittest.TestCase):
    def test_owned_server_is_rootless_loopback_and_fake_runtime(self) -> None:
        argv = mod.build_server_argv("/b/rustkube-server-single", "/w/data", "/w/kc", 16443, 16444, "n1", "durable")
        self.assertEqual(argv[:3], ["/b/rustkube-server-single", "server", "--single-node"])
        for flag in ("--fake-runtime", "--no-proxy", "--bind-addr=127.0.0.1:16443",
                     "--metrics-bind-addr=127.0.0.1:16444", "--kubeconfig=/w/kc", "--node-name=n1"):
            self.assertIn(flag, argv)
        self.assertNotIn("--ephemeral", argv)
        self.assertFalse([a for a in argv if "0.0.0.0" in a])
        eph = mod.build_server_argv("/b/s", "/w/d", "/w/kc", 1, 2, "n1", "ephemeral")
        self.assertIn("--ephemeral", eph)
        with self.assertRaises(mod.GateError):
            mod.build_server_argv("/b/s", "/w/d", "/w/kc", 1, 2, "n1", "bogus")

    def test_missing_server_binary_is_a_setup_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
            with self.assertRaises(mod.GateError) as cm:
                mod.start_owned_server(d, pathlib.Path(d), "n", "durable", 1.0)
            self.assertNotIsInstance(cm.exception, mod.VerificationError)


# ---------------------------------------------------------------------------
# Digest-verified binary acquisition
# ---------------------------------------------------------------------------


class FakeRegistry:
    """Serves a fake image index / manifest / layer for oci_fetch_binary."""

    def __init__(self, binary: bytes = b"#!/bin/sh\necho fake ksm\n", member: str = "kube-state-metrics") -> None:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for name, data in ((".wh.ignored", b""), ("etc/passwd", b"root:x:0:0\n"), (member, binary)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755
                tar.addfile(info, io.BytesIO(data))
        self.layer = buf.getvalue()
        self.layer_digest = "sha256:" + hashlib.sha256(self.layer).hexdigest()
        self.manifest = json.dumps({"schemaVersion": 2, "layers": [
            {"digest": "sha256:" + "0" * 64}, {"digest": self.layer_digest}]}).encode()
        self.manifest_digest = "sha256:" + hashlib.sha256(self.manifest).hexdigest()
        self.index = json.dumps({"manifests": [
            {"digest": self.manifest_digest, "platform": {"os": "linux", "architecture": "amd64"}},
            {"digest": "sha256:" + "1" * 64, "platform": {"os": "linux", "architecture": "arm64"}},
        ]}).encode()
        self.index_digest = "sha256:" + hashlib.sha256(self.index).hexdigest()
        self.binary = binary
        self.gets: list[str] = []

    def pin(self) -> dict[str, Any]:
        pin = copy.deepcopy(PIN)
        pin["registry"] = "https://registry.invalid"
        pin["index_digest"] = self.index_digest
        pin["platforms"]["linux/amd64"] = {
            "manifest_digest": self.manifest_digest,
            "layer_digest": self.layer_digest,
            "layer_size": len(self.layer),
            "binary_sha256": hashlib.sha256(self.binary).hexdigest(),
            "binary_size": len(self.binary),
        }
        return pin

    def get_bytes(self, url: str, accept: str, max_bytes: int) -> bytes:
        self.gets.append(url)
        if url.endswith(self.index_digest):
            self.assertAccept(accept, "manifest.list")
            return self.index
        if url.endswith(self.manifest_digest):
            self.assertAccept(accept, "manifest.v2")
            return self.manifest
        raise OSError(f"404 {url}")

    @staticmethod
    def assertAccept(accept: str, needle: str) -> None:
        if needle not in accept:
            raise OSError(f"bad Accept {accept!r}")

    def get_to_file(self, url: str, dest: pathlib.Path, max_bytes: int) -> tuple[str, int]:
        self.gets.append(url)
        if not url.endswith(self.layer_digest):
            raise OSError(f"404 {url}")
        dest.write_bytes(self.layer)
        return hashlib.sha256(self.layer).hexdigest(), len(self.layer)


class BinaryAcquisition(TmpCase):
    def acquire(self, reg: FakeRegistry, pin: dict[str, Any] | None = None, **kw: Any) -> tuple[pathlib.Path, dict]:
        versions = {**VERSIONS, "kube-state-metrics": pin or reg.pin()}
        run_dir = kw.pop("run_dir", self.tmp / "run-bin")
        opts = dict(explicit=None, cache_dir=self.tmp / "cache", offline=False, fetcher=reg, run_dir=run_dir)
        opts.update(kw)
        return mod.acquire_ksm_binary(versions, "linux/amd64", **opts)

    def leftovers(self) -> list[str]:
        return [p.name for p in (self.tmp / "cache").rglob(".*")] if (self.tmp / "cache").exists() else []

    def test_pull_verifies_every_hop_and_caches(self) -> None:
        reg = FakeRegistry()
        path, info = self.acquire(reg)
        self.assertEqual(info["source"], "registry")
        self.assertEqual(path.read_bytes(), reg.binary)
        self.assertTrue(os.access(path, os.X_OK))
        self.assertEqual(path.parent, self.tmp / "run-bin")
        self.assertEqual(os.lstat(path.parent).st_mode & 0o777, 0o700)
        self.assertEqual(os.lstat(path).st_mode & 0o777, 0o500)
        cached = pathlib.Path(info["cache_path"])
        self.assertEqual(cached.parent.name, "linux-amd64")
        self.assertEqual(self.leftovers(), [])
        n = len(reg.gets)
        path2, info2 = self.acquire(reg)
        self.assertEqual(info2["source"], "cache")
        self.assertEqual(path2.parent, self.tmp / "run-bin")
        self.assertNotEqual(path2, cached)
        self.assertEqual(path2.read_bytes(), reg.binary)
        self.assertEqual(len(reg.gets), n)

    def test_cache_and_explicit_toctou_eliminated_by_private_run_copy(self) -> None:
        reg = FakeRegistry()
        path, info = self.acquire(reg)
        cached = pathlib.Path(info["cache_path"])
        # Mutating or deleting the cache file after acquisition cannot affect the run-owned copy!
        cached.write_bytes(b"post-verify-tamper")
        self.assertEqual(path.read_bytes(), reg.binary)
        cached.unlink()
        self.assertEqual(path.read_bytes(), reg.binary)
        # Same for --ksm-bin
        good = self.tmp / "ksm-good"
        good.write_bytes(reg.binary)
        run_copy, info2 = self.acquire(reg, explicit=str(good))
        self.assertEqual(info2["source"], "--ksm-bin")
        self.assertNotEqual(run_copy, good.resolve())
        self.assertEqual(run_copy.parent, self.tmp / "run-bin")
        good.write_bytes(b"post-verify-tamper")
        self.assertEqual(run_copy.read_bytes(), reg.binary)

    def test_no_pid_staging_symlink_clobber_and_exclusive_get_to_file(self) -> None:
        reg = FakeRegistry()
        cache_plat = self.tmp / "cache" / PIN["version"] / "linux-amd64"
        cache_plat.mkdir(parents=True, exist_ok=True)
        victim = self.tmp / "victim"
        victim.write_bytes(b"untouched")
        # Pre-plant symlinks at the old PID-derived paths: oci_fetch_binary must NEVER follow them!
        (cache_plat / f".layer-{os.getpid()}.tgz").symlink_to(victim)
        (cache_plat / f".kube-state-metrics-{os.getpid()}.tmp").symlink_to(victim)
        path, info = self.acquire(reg)
        self.assertEqual(info["source"], "registry")
        self.assertEqual(path.read_bytes(), reg.binary)
        self.assertEqual(victim.read_bytes(), b"untouched")
        # Also verify HttpFetcher.get_to_file refuses pre-existing symlinks/files via O_CREAT|O_EXCL|O_NOFOLLOW.
        sym = self.tmp / "pre-existing-sym"
        sym.symlink_to(victim)
        with self.assertRaises(OSError):
            mod.HttpFetcher().get_to_file("https://example.invalid/blob", sym, 1024)
        self.assertEqual(victim.read_bytes(), b"untouched")

    def test_corrupt_or_symlink_cache_is_replaced(self) -> None:
        reg = FakeRegistry()
        _, info0 = self.acquire(reg)
        cached = pathlib.Path(info0["cache_path"])
        cached.write_bytes(b"tampered")
        path2, info = self.acquire(reg)
        self.assertEqual(info["source"], "registry")
        self.assertEqual(path2.read_bytes(), reg.binary)
        # Symlink in cache dir is unlinked and re-fetched, never followed!
        decoy = self.tmp / "decoy"
        decoy.write_bytes(reg.binary)
        cached.unlink()
        cached.symlink_to(decoy)
        path3, info3 = self.acquire(reg)
        self.assertEqual(info3["source"], "registry")
        self.assertEqual(path3.read_bytes(), reg.binary)
        self.assertFalse(os.path.islink(cached))

    def test_digest_mismatches_are_fatal(self) -> None:
        reg = FakeRegistry()
        cases: dict[str, Callable[[dict[str, Any]], None]] = {
            "index": lambda p: p.update(index_digest="sha256:" + "2" * 64),
            "manifest-not-in-index": lambda p: p["platforms"]["linux/amd64"].update(manifest_digest="sha256:" + "3" * 64),
            "layer-not-in-manifest": lambda p: p["platforms"]["linux/amd64"].update(layer_digest="sha256:" + "4" * 64),
            "layer-size": lambda p: p["platforms"]["linux/amd64"].update(layer_size=1),
            "binary": lambda p: p["platforms"]["linux/amd64"].update(binary_sha256="5" * 64),
            "member": lambda p: p.update(binary_member="not-there"),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                pin = reg.pin()
                mutate(pin)
                with self.assertRaises(mod.GateError):
                    self.acquire(reg, pin)
                self.assertEqual(self.leftovers(), [])
                self.assertFalse(any(p.is_file() for p in (self.tmp / "cache").rglob("kube-state-metrics")))

    def test_registry_errors_become_gate_errors(self) -> None:
        reg = FakeRegistry()
        pin = reg.pin()
        reg.layer_digest = "sha256:" + "6" * 64  # blob URL now 404s
        with self.assertRaises(mod.GateError):
            self.acquire(reg, pin)
        self.assertEqual(self.leftovers(), [])

    def test_index_platform_must_match(self) -> None:
        reg = FakeRegistry()
        reg.index = reg.index.replace(b'"amd64"', b'"s390x"')
        reg.index_digest = "sha256:" + hashlib.sha256(reg.index).hexdigest()
        with self.assertRaises(mod.GateError):
            self.acquire(reg)

    def test_offline_and_explicit_binary(self) -> None:
        reg = FakeRegistry()
        with self.assertRaises(mod.GateError):
            self.acquire(reg, offline=True)
        self.assertEqual(reg.gets, [])
        good = self.tmp / "ksm-good"
        good.write_bytes(reg.binary)
        path, info = self.acquire(reg, explicit=str(good))
        self.assertEqual(info["source"], "--ksm-bin")
        self.assertEqual(info["source_path"], str(good.resolve()))
        self.assertEqual(path.parent, self.tmp / "run-bin")
        self.assertEqual(path.read_bytes(), reg.binary)
        bad = self.tmp / "ksm-bad"
        bad.write_bytes(b"rebuilt or patched kube-state-metrics")
        with self.assertRaises(mod.GateError):
            self.acquire(reg, explicit=str(bad))
        with self.assertRaises(mod.GateError):
            self.acquire(reg, explicit=str(self.tmp / "absent"))
        self.assertEqual(reg.gets, [])

    def test_unpinned_platform(self) -> None:
        versions = copy.deepcopy(VERSIONS)
        with self.assertRaises(mod.GateError):
            mod.acquire_ksm_binary(versions, "linux/s390x", explicit=None, cache_dir=self.tmp, offline=False,
                                   fetcher=FakeRegistry(), run_dir=self.tmp / "run-bin")


# ---------------------------------------------------------------------------
# Processes and work dir teardown (real processes, no network)
# ---------------------------------------------------------------------------


class ProcessTeardown(TmpCase):
    def spawn(self, code: str) -> subprocess.Popen[bytes]:
        return subprocess.Popen([sys.executable, "-c", code], start_new_session=True,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def test_sigterm_stops_group(self) -> None:
        proc = self.spawn("import time; time.sleep(60)")
        res = mod.stop_process_group(proc, grace_s=5)
        self.assertEqual((res["stopped"], res["signal"], res["ok"]), (True, "SIGTERM", True))
        self.assertIsNotNone(proc.poll())

    def test_sigkill_after_grace_and_children_reaped(self) -> None:
        marker = self.tmp / "child.pid"
        code = (
            "import signal, subprocess, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            f"c = subprocess.Popen([sys.executable, '-c', 'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
            f"open({str(marker)!r}, 'w').write(str(c.pid))\n"
            "time.sleep(60)\n"
        )
        proc = self.spawn(code)
        deadline = time.monotonic() + 20
        while not (marker.exists() and marker.read_text()) and time.monotonic() < deadline:
            self.assertIsNone(proc.poll(), "group leader exited early")
            time.sleep(0.05)
        child = int(marker.read_text())
        res = mod.stop_process_group(proc, grace_s=0.5)
        # Reaped (stopped=True), but forced SIGKILL fails the graceful shutdown check (ok=False)!
        self.assertEqual((res["stopped"], res["signal"], res["ok"]), (True, "SIGKILL", False))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                os.kill(child, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        with self.assertRaises(ProcessLookupError):
            os.kill(child, 0)

    def test_already_exited_and_never_started(self) -> None:
        proc = self.spawn("pass")
        proc.wait(timeout=10)
        res = mod.stop_process_group(proc)
        self.assertTrue(res["already_exited"])
        # Reaped before teardown (by Popen.wait): never signalled, so NOT stopped (R4 P1-6).
        self.assertEqual((res["stopped"], res["lost_child"], res["ok"]), (False, True, False))
        # When require_alive=True (owned server), any premature exit fails!
        res_alive = mod.stop_process_group(proc, require_alive=True)
        self.assertFalse(res_alive["ok"])
        # Non-zero crash (rc=17) always fails even without require_alive!
        crashed = self.spawn("import sys; sys.exit(17)")
        crashed.wait(timeout=10)
        res_crash = mod.stop_process_group(crashed)
        self.assertEqual((res_crash["already_exited"], res_crash["returncode"], res_crash["ok"]), (True, 17, False))
        self.assertTrue(mod.stop_process_group(None)["stopped"])

    def test_workdir_lifecycle_and_guard(self) -> None:
        pin = mod.make_workdir(str(self.tmp))
        wd = pin.path
        self.assertTrue(wd.name.startswith(mod.WORKDIR_PREFIX))
        self.assertEqual(wd.stat().st_mode & 0o777, 0o700)
        (wd / "f").write_text("x")
        res_ok = mod.remove_workdir(pin)
        self.assertTrue(res_ok["removed"] and res_ok["ok"])
        self.assertFalse(wd.exists())
        foreign = self.tmp / "not-ours"
        foreign.mkdir()
        res = mod.remove_workdir(foreign)  # type: ignore[arg-type]
        self.assertFalse(res["removed"])
        self.assertFalse(res["ok"])
        self.assertTrue(foreign.exists())
        self.assertTrue(mod.remove_workdir(None)["removed"])

    def test_remove_workdir_refuses_symlink_or_inode_or_parent_replacement(self) -> None:
        # 1. Replaced with symlink -> refused, target untouched!
        pin1 = mod.make_workdir(str(self.tmp))
        victim = self.tmp / "victim-dir"
        victim.mkdir()
        (victim / "keep").write_text("precious")
        pin1.path.rmdir()
        pin1.path.symlink_to(victim)
        res1 = mod.remove_workdir(pin1)
        self.assertEqual((res1["removed"], res1["ok"]), (False, False))
        self.assertTrue((victim / "keep").exists())
        pin1.path.unlink()

        # 2. Replaced with another real directory (different inode) -> refused!
        pin2 = mod.make_workdir(str(self.tmp))
        pin2.path.rmdir()
        pin2.path.mkdir()
        (pin2.path / "new").write_text("replaced")
        res2 = mod.remove_workdir(pin2)
        self.assertEqual((res2["removed"], res2["ok"]), (False, False))
        self.assertTrue((pin2.path / "new").exists())

        # 3. Parent directory replaced (different inode) -> refused!
        parent = self.tmp / "p"
        parent.mkdir()
        pin3 = mod.make_workdir(str(parent))
        pin3_name = pin3.path.name
        pin3.path.rmdir()
        parent.rmdir()
        parent.mkdir()
        (parent / pin3_name).mkdir()
        res3 = mod.remove_workdir(pin3)
        self.assertEqual((res3["removed"], res3["ok"]), (False, False))

    def test_remove_workdir_checks_mounts_raw_bytes_lf_and_rmtree_errors(self) -> None:
        # Mount point under workdir (including octal-escaped space and CR that must not split lines)
        sub_base = self.tmp / "with space"
        sub_base.mkdir()
        pin = mod.make_workdir(str(sub_base))
        mnt_escaped = os.fsencode(pin.path / "sub").replace(b" ", rb"\040")
        mounts_file = self.tmp / "fake_mounts"
        # Include a CR inside another mount line to prove raw LF splitting is used (not splitlines)
        mounts_file.write_bytes(
            b"tmpfs /tmp/fake\rline tmpfs rw 0 0\n"
            + b"tmpfs " + mnt_escaped + b" tmpfs rw 0 0\n"
        )
        res = mod.remove_workdir(pin, mounts_path=mounts_file)
        self.assertEqual((res["removed"], res["ok"]), (False, False))
        self.assertIn("mount", res["error"])
        self.assertTrue(pin.path.exists())
        # Unreadable mounts file fails closed
        res_unreadable = mod.remove_workdir(pin, mounts_path=self.tmp / "no-such-mounts")
        self.assertEqual((res_unreadable["removed"], res_unreadable["ok"]), (False, False))
        # Removal error is NOT silently ignored
        locked = pin.path / "locked"
        locked.mkdir()
        (locked / "file").write_text("x")
        os.chmod(locked, 0o500)
        try:
            if os.geteuid() != 0:
                res_err = mod.remove_workdir(pin)
                self.assertEqual((res_err["removed"], res_err["ok"]), (False, False))
                self.assertIn("rmtree", res_err["error"])
        finally:
            os.chmod(locked, 0o700)
        res_clean = mod.remove_workdir(pin)
        self.assertEqual((res_clean["removed"], res_clean["ok"]), (True, True))

    def test_scan_ksm_log_file_reads_full_file_and_fails_on_error(self) -> None:
        big_log = self.tmp / "ksm-big.log"
        # Put an error at byte 0 followed by 350 KiB of normal log lines (> 256 KiB tail!)
        with open(big_log, "w", encoding="utf-8") as fh:
            fh.write("E1205 reflector.go:1] Failed to watch *v1.Pod\n")
            fh.write(("I1205 ok line " + "x" * 100 + "\n") * 3200)
        self.assertGreater(big_log.stat().st_size, 300 * 1024)
        hits = mod.scan_ksm_log_file(big_log)
        self.assertEqual(len(hits), 1)
        self.assertIn("Failed to watch", hits[0])
        # Missing/unreadable log raises VerificationError (never silently returns [])
        with self.assertRaises(mod.VerificationError):
            mod.scan_ksm_log_file(self.tmp / "missing.log")

    def test_read_tail_and_report_writer_safety(self) -> None:
        p = self.tmp / "log"
        p.write_bytes(b"a" * 100 + b"TAIL")
        self.assertEqual(mod.read_tail(p, 4), "TAIL")
        self.assertEqual(mod.read_tail(self.tmp / "absent"), "")
        out = self.tmp / "sub" / "report.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        # Pre-planted `.tmp` symlink must never be followed
        victim = self.tmp / "victim.txt"
        victim.write_text("safe")
        (out.parent / (out.name + ".tmp")).symlink_to(victim)
        mod.write_report({"verdict": "prep-pass"}, str(out))
        self.assertEqual(json.loads(out.read_text())["verdict"], "prep-pass")
        self.assertEqual(os.lstat(out).st_mode & 0o777, 0o600)
        self.assertEqual(victim.read_text(), "safe")
        # Direct symlink destination (existing target AND dangling) is refused!
        sym_existing = self.tmp / "sub" / "sym-existing.json"
        sym_existing.symlink_to(victim)
        with self.assertRaises(mod.GateError):
            mod.write_report({"verdict": "prep-pass"}, str(sym_existing))
        self.assertEqual(victim.read_text(), "safe")
        sym_dangling = self.tmp / "sub" / "sym-dangling.json"
        sym_dangling.symlink_to(self.tmp / "never-created")
        with self.assertRaises(mod.GateError):
            mod.write_report({"verdict": "prep-pass"}, str(sym_dangling))
        self.assertFalse((self.tmp / "never-created").exists())

    def test_sigterm_during_server_startup_tears_down_child_and_workdir(self) -> None:
        # P1-11: real subprocess interrupted by SIGTERM while server is starting up
        # must stop the child server process (no orphan) and remove its workdir!
        bin_dir = self.tmp / "fake-bin"
        bin_dir.mkdir()
        pid_file = self.tmp / "server.pid"
        fake_server = bin_dir / mod.SERVER_BIN
        fake_server.write_text(
            f"#!{sys.executable}\n"
            "import os, time\n"
            f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
            "time.sleep(60)\n",
            encoding="utf-8",
        )
        os.chmod(fake_server, 0o755)
        work_base = self.tmp / "wb"
        work_base.mkdir()
        report_out = self.tmp / "sigterm-report.json"
        driver = (
            f"import pathlib, sys; sys.path.insert(0, {str(TOOLS_DIR)!r})\n"
            "import test_kube_state_metrics as m\n"
            "class D(m.RealDeps):\n"
            "    def ensure_ksm_binary(self, cfg, versions, workdir, **_kw):\n"
            "        return pathlib.Path('/fake/ksm'), {'version': 'v2.20.0', 'source': 'fake'}\n"
            "    def ksm_self_report(self, binary):\n"
            "        res = ','.join(sorted(m.RESOURCES))\n"
            "        return {'version_text': 'kube-state-metrics, version v2.20.0\\n',\n"
            "                'help_text': f'--resources string Defaults to \"{res}\"\\n'}\n"
            f"rc = m.main(['--bin-dir', {str(bin_dir)!r}, '--work-base', {str(work_base)!r},\n"
            f"             '--report-out', {str(report_out)!r}, '--startup-timeout', '30'], D())\n"
            "sys.exit(rc)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", driver],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 15
            while not (pid_file.exists() and pid_file.read_text().strip()) and time.monotonic() < deadline:
                if proc.poll() is not None:
                    err_text = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                    self.fail(f"driver exited early rc={proc.returncode}: {err_text}")
                time.sleep(0.05)
            child_pid = int(pid_file.read_text().strip())
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=15)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()
        # Server child must be gone (not orphaned!)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        with self.assertRaises(ProcessLookupError):
            os.kill(child_pid, 0)
        # Workdir removed and report written cleanly
        self.assertEqual(list(work_base.iterdir()), [])
        rep = json.loads(report_out.read_text(encoding="utf-8"))
        self.assertTrue(rep.get("interrupted"))
        self.assertTrue(rep["teardown"]["ok"])

    def test_start_ksm_registers_handle_before_readiness_wait(self) -> None:
        # P1-11: on_spawn receives KsmProcess immediately upon Popen, before readiness polling
        fake_ksm = self.tmp / "fake-ksm"
        fake_ksm.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(60)\n", encoding="utf-8")
        os.chmod(fake_ksm, 0o755)
        pin = mod.make_workdir(str(self.tmp))
        kc = mod.materialize_pinned_kubeconfig(PLAIN_INFO)
        exe = _seal_fake(mod, fake_ksm)
        self.addCleanup(mod.close_workdir_pin, pin)
        self.addCleanup(kc.close)
        self.addCleanup(exe.close)
        spawned: list[mod.KsmProcess] = []
        try:
            with self.assertRaises(mod.VerificationError):
                mod.start_ksm_process(exe, kc, self.tmp, "watch", 0.3, on_spawn=spawned.append)
            self.assertEqual(len(spawned), 1)
            self.assertTrue(spawned[0].alive())
        finally:
            for ksm in spawned:
                ksm.stop()
        self.assertFalse(spawned[0].alive())

    # -- Astra R2 P1-4: never killpg a PGID whose leader was already reaped -------------

    def test_r2_p1_4_group_signals_sent_before_leader_is_reaped(self) -> None:
        for code, already_exited in (("import time; time.sleep(60)", False), ("pass", True)):
            with self.subTest(already_exited=already_exited):
                proc = self.spawn(code)
                if already_exited:
                    # Exited but NOT reaped (zombie): liveness checks must not reap it either.
                    self.assertEqual(mod._wait_leader_exit(proc, 10), mod.LEADER_EXITED_UNREAPED)
                    ksm = mod.KsmProcess("probe", proc, 1, 2, self.tmp / "x.log")
                    self.assertFalse(ksm.alive())
                    self.assertIsNone(proc.returncode, "alive() reaped the group leader")
                calls = _spy_killpg_during(lambda: mod.stop_process_group(proc, grace_s=5), proc)
                self.assertTrue(calls, "no group signal sent")
                self.assertEqual([rc for rc, _ in calls], [None] * len(calls), calls)
                self.assertEqual(proc.returncode, 0 if already_exited else -signal.SIGTERM)

    def test_r2_p1_4_reaped_leader_group_is_never_signalled(self) -> None:
        proc = self.spawn("pass")
        proc.wait(timeout=10)  # reaped elsewhere: its PID/PGID may now belong to someone else
        calls: list[Any] = []
        with mock.patch.object(mod.os, "killpg", side_effect=lambda *a: calls.append(a)):
            res = mod.stop_process_group(proc)
        self.assertEqual(calls, [])
        self.assertEqual((res["already_exited"], res["group_signalled"], res["ok"]), (True, False, False))

    # -- Astra R2 P1-3: FD-anchored work dir removal --------------------------------------

    def test_r2_p1_3_replacement_during_mount_scan_is_never_removed(self) -> None:
        for precious in (True, False):
            with self.subTest(precious=precious):
                base = self.tmp / f"b{int(precious)}"
                base.mkdir()
                pin = mod.make_workdir(str(base))
                (pin.path / "sub").mkdir()
                (pin.path / "sub" / "f").write_text("run data")
                moved = pin.path.with_name(pin.path.name + "-moved")

                def swap(path: Any, mounts_path: Any = None) -> bool:
                    os.rename(pin.path, moved)
                    pin.path.mkdir()
                    if precious:
                        (pin.path / "keep").write_text("precious")
                    return False

                with mock.patch.object(mod, "has_mount_under", swap):
                    res = mod.remove_workdir(pin)
                self.assertEqual((res["removed"], res["ok"]), (False, False))
                self.assertIn("replaced during removal", res["error"])
                self.assertTrue(pin.path.is_dir())
                if precious:
                    self.assertEqual((pin.path / "keep").read_text(), "precious")
                # The pinned original was emptied through its FD (never re-resolved by path).
                self.assertEqual(list(moved.iterdir()), [])
                mod.close_workdir_pin(pin)

    def test_r2_p1_3_fd_removal_never_crosses_devices_or_follows_symlinks(self) -> None:
        pin = mod.make_workdir(str(self.tmp))
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "keep").write_text("x")
        (pin.path / "link").symlink_to(outside)
        (pin.path / "d").mkdir()
        (pin.path / "d" / "f").write_text("y")
        fd = os.open(pin.path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(OSError) as ctx:
                mod._rmtree_contents_fd(fd, pin.dev + 1)  # every subdir looks like another device
            self.assertEqual(ctx.exception.errno, errno.EXDEV)
            self.assertTrue((pin.path / "d" / "f").exists())
        finally:
            os.close(fd)
        res = mod.remove_workdir(pin)
        self.assertEqual((res["removed"], res["ok"]), (True, True), res)
        self.assertEqual((outside / "keep").read_text(), "x")

    def test_r2_p1_3_pinned_writes_go_through_the_dir_fd(self) -> None:
        pin = mod.make_workdir(str(self.tmp))
        p = mod.write_pinned_file(pin, "a.kubeconfig", b"{}\n")
        self.assertEqual(p, pin.path / "a.kubeconfig")
        self.assertEqual(os.lstat(p).st_mode & 0o777, 0o400)
        with self.assertRaises(FileExistsError):
            mod.write_pinned_file(pin, "a.kubeconfig", b"again")
        (pin.path / "victim-link").symlink_to(self.tmp / "victim")
        with self.assertRaises(OSError):
            mod.write_pinned_file(pin, "victim-link", b"x")
        self.assertFalse((self.tmp / "victim").exists())
        for bad in ("../escape", "", ".."):
            with self.assertRaises(mod.GateError):
                mod.write_pinned_file(pin, bad, b"x")
        self.assertTrue(mod.remove_workdir(pin)["removed"])

    # -- Astra R2 P1-5: SIGTERM during teardown is applied to the report -----------------

    def test_r2_p1_5_sigterm_during_teardown_under_every_optimization_level(self) -> None:
        for flags in (["-B"], ["-B", "-O"], ["-B", "-OO"]):
            with self.subTest(flags=flags):
                base = self.tmp / f"wb{flags[-1].strip('-')}"
                base.mkdir()
                out = self.tmp / f"rep-{base.name}.json"
                driver = (
                    f"import os, signal, sys; sys.path.insert(0, {str(TOOLS_DIR)!r})\n"
                    "import test_unit as tu, test_kube_state_metrics as m\n"
                    "class D(tu.FakeDeps):\n"
                    "    def remove_workdir(self, pin):\n"
                    "        os.kill(os.getpid(), signal.SIGTERM)\n"
                    "        return super().remove_workdir(pin)\n"
                    f"rc = m.main(['--kubeconfig', '/nonexistent/kc', '--report-out', {str(out)!r},\n"
                    "             '--startup-timeout', '5', '--sync-timeout', '5', '--converge-timeout', '5'],\n"
                    f"            D(tu.FakeApi(), {str(base)!r}))\n"
                    "sys.exit(rc)\n"
                )
                cp = subprocess.run([sys.executable, *flags, "-c", driver], capture_output=True, timeout=120,
                                    check=False, env={**os.environ, "TMPDIR": str(self.tmp)})
                self.assertEqual(cp.returncode, 128 + signal.SIGTERM, cp.stderr.decode()[-2000:])
                rep = json.loads(out.read_text(encoding="utf-8"))
                self.assertTrue(rep["interrupted"])
                self.assertEqual(rep["interrupted_signal"], "SIGTERM")
                self.assertEqual(rep["interrupted_signals"][0]["during"], "teardown")
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("error", False))
                self.assertEqual(rep["exit_code"], 128 + signal.SIGTERM)
                self.assertTrue(rep["teardown"]["ok"], rep["teardown"])
                self.assertEqual(list(base.iterdir()), [])


def _spy_killpg_during(fn: Callable[[], Any], proc: subprocess.Popen[bytes]) -> list[tuple[Any, int]]:
    """Run `fn` recording `(proc.returncode, sig)` at every `os.killpg` call."""
    real_killpg = os.killpg
    calls: list[tuple[Any, int]] = []

    def spy(pgid: int, sig: int) -> None:
        calls.append((proc.returncode, int(sig)))
        real_killpg(pgid, sig)

    with mock.patch.object(os, "killpg", side_effect=spy):
        fn()
    return calls


# ---------------------------------------------------------------------------
# End-to-end gate runs against fakes
# ---------------------------------------------------------------------------


class GateRuns(TmpCase):
    def run_gate(
        self,
        owned: bool = True,
        api: FakeApi | None = None,
        expect_workdir_kept: bool = False,
        **deps_kw: Any,
    ) -> tuple[dict, FakeDeps]:
        api = api or FakeApi()
        deps = FakeDeps(api, str(self.tmp), **deps_kw)
        report = mod.run_gate(fast_cfg(owned=owned), deps)
        for ksm in deps.ksms:
            self.assertTrue(ksm.stopped, ksm.label)
        if expect_workdir_kept:
            for wd in deps.workdirs:
                self.assertTrue(wd.exists(), wd)
        else:
            # Teardown always leaves no work dir and no running KSM behind.
            for wd in deps.workdirs:
                self.assertFalse(wd.exists(), wd)
            self.assertEqual(list(self.tmp.iterdir()), [])
        return report, deps

    def assertFailed(self, report: dict, needle: str, verdict: str = "fail", phase: str | None = None) -> None:
        self.assertEqual(report["verdict"], verdict, report["errors"])
        self.assertFalse(report["counts_for_gate"])
        self.assertTrue(any(needle in e for e in report["errors"]), (needle, report["errors"]))
        if phase is not None:
            failed = [p["name"] for p in report["phases"] if not p["ok"]]
            self.assertEqual(failed, [phase])

    def test_live_quota_controller_recount_is_what_ksm_must_report(self) -> None:
        # A live ResourceQuota controller overwrites the seeded used=1 with the real pod count:
        # KSM agreeing with the API server's live status.used.pods passes.
        api = quota_controller_api("8")
        report, _ = self.run_gate(owned=True, api=api)
        self.assertEqual(report["verdict"], "prep-pass", report["errors"])
        self.assertIn(("GET", QUOTA_PATH), api.calls)

    def test_ksm_stale_quota_used_fails_against_live_status(self) -> None:
        report, _ = self.run_gate(owned=True, api=quota_controller_api("8"),
                                  ksm_opts={"watch": {"ignore_updates": ("resourcequotas",)}})
        self.assertFailed(report, "== 8 (got 1)", phase="seed (create) via watch")

    def test_live_quota_used_below_one_fails(self) -> None:
        # The run namespace always holds seeded pods: a live used count of 0 is wrong.
        report, _ = self.run_gate(owned=True, api=quota_controller_api("0"))
        self.assertFailed(report, "live status.used.pods '0' < 1", phase="seed (create) via watch")

    def test_owned_server_happy_path(self) -> None:
        report, deps = self.run_gate(owned=True)
        # P1-1: prep run emits distinct scoped verdict `prep-pass` with counts_for_gate=False!
        self.assertEqual(report["verdict"], "prep-pass", report["errors"])
        self.assertFalse(report["counts_for_gate"])
        self.assertEqual(report["missing_criteria"], ["k3s-metrics-comparison", "24h-relist-observation"])
        self.assertTrue(all(p["ok"] for p in report["phases"]))
        self.assertEqual([p["name"] for p in report["phases"]], [
            "kube-state-metrics binary", "target", "discovery", "watch instance: initial sync",
            "seed (create) via watch", "mutations via watch", "relist instance", "delete via watch",
            "telemetry and logs"])
        self.assertEqual(len(report["mutations"]), 9)
        self.assertTrue(all(m["ok"] for m in report["mutations"]))
        # P1-4: ResourceQuota /status was populated via PUT /status
        self.assertIn(("PUT", "/api/v1/namespaces/ksm-e2e-t0k3n/resourcequotas/compute/status"), deps.api.calls)
        # P1-13: exact same run-owned binary path passed to self_report, watch, and relist
        exec_paths = {p for _, p in deps.binary_execs}
        self.assertEqual(len(exec_paths), 1)
        self.assertEqual([who for who, _ in deps.binary_execs], ["self_report", "ksm:watch", "ksm:relist"])
        self.assertEqual(report["target"]["identity"]["compiler"], "rustc")
        self.assertEqual(report["target"]["node"], mod.DEFAULT_NODE_NAME)
        self.assertEqual(report["discovery"]["missing"], [])
        self.assertEqual(set(report["telemetry"]), {"watch", "relist"})
        for tele in report["telemetry"].values():
            self.assertEqual(tele["errors"], [])
            self.assertEqual(len(tele["resources"]), 32)
        self.assertTrue(report["teardown"]["ok"])
        self.assertFalse(deps.server.up)
        node = deps.api.store[("nodes", None, mod.DEFAULT_NODE_NAME)]
        self.assertNotIn("unschedulable", node["spec"])
        json.dumps(report)

    def test_finalize_verdict_requires_both_k3s_and_24h_for_gate_pass(self) -> None:
        for k3s, h24, want_v, want_gate, want_missing in (
            (False, False, "prep-pass", False, ["k3s-metrics-comparison", "24h-relist-observation"]),
            (True, False, "prep-pass", False, ["24h-relist-observation"]),
            (False, True, "prep-pass", False, ["k3s-metrics-comparison"]),
            (True, True, "pass", True, []),
        ):
            rep = mod.new_report(fast_cfg())
            rep["criteria"]["all_default_collectors_synced"] = True
            rep["criteria"]["k3s_metrics_comparison"] = k3s
            rep["criteria"]["relist_24h_observation"] = h24
            mod._finalize_success_verdict(rep)
            self.assertEqual((rep["verdict"], rep["counts_for_gate"], rep["missing_criteria"]),
                             (want_v, want_gate, want_missing))

    def test_watchlist_mode_passes_and_records_sync_mode(self) -> None:
        opts = {"watchlist": True}
        report, _ = self.run_gate(ksm_opts={"watch": opts, "relist": opts})
        self.assertEqual(report["verdict"], "prep-pass", report["errors"])
        self.assertFalse(report["counts_for_gate"])
        self.assertEqual(set(report["telemetry"]["watch"]["sync_mode"].values()), {"watch-list"})
        self.assertIn("watch-list", report["phases"][3]["detail"])

    def test_watchlist_fallback_errors_fail_fast(self) -> None:
        # What an unserved resource looks like with streaming WatchList: the
        # watch fails, the fallback LIST fails, both counters move.
        opts = {"watchlist": True, "list_errors": {"*v1.StorageClass": 1}, "watch_errors": {"*v1.StorageClass": 1}}
        report, _ = self.run_gate(ksm_opts={"watch": opts})
        self.assertFailed(report, "*v1.StorageClass: kube_state_metrics_list_total", phase="watch instance: initial sync")

    def test_kubeconfig_mode_cleans_up_everything_it_created(self) -> None:
        api = FakeApi(node_name="existing-node")
        before = set(api.store)
        report, deps = self.run_gate(owned=False, api=api)
        self.assertEqual(report["verdict"], "prep-pass", report["errors"])
        self.assertFalse(report["counts_for_gate"])
        self.assertEqual(len(report["mutations"]), 7)
        self.assertEqual(set(api.store), before)
        self.assertIsNone(deps.server)
        self.assertEqual(api.store[("nodes", None, "existing-node")]["spec"], {})
        deletes = [p for m, p in api.calls if m == "DELETE"]
        self.assertIn("/api/v1/namespaces/ksm-e2e-t0k3n", deletes)
        # P1-7: every PATCH in shared mode carried metadata.uid and metadata.resourceVersion
        patches = [(p, b) for m, p, b in api.requests if m == "PATCH"]
        self.assertTrue(patches)
        for p, body in patches:
            self.assertIn("uid", body.get("metadata", {}), p)
            self.assertIn("resourceVersion", body.get("metadata", {}), p)

    def test_stale_relist_configmap_rv_fails(self) -> None:
        # P1-2: stale relist returning RV 1 instead of exact mutated RV MUST fail!
        report, _ = self.run_gate(ksm_opts={"relist": {"stale_configmap_rv": "1"}})
        self.assertFailed(report, "kube_configmap_metadata_resource_version", phase="relist instance")

    def test_watch_wrong_configmap_rv_fails(self) -> None:
        # P1-2: watch returning RV 999999 (different from pre-mutation, but NOT the exact PATCH RV) MUST fail!
        report, _ = self.run_gate(ksm_opts={"watch": {"stale_configmap_rv": "999999"}})
        self.assertFailed(report, "kube_configmap_metadata_resource_version", phase="mutations via watch")

    def test_delete_phase_checks_absence_and_presence_on_same_snapshot(self) -> None:
        # P1-3: alternating empty scrape + full pre-delete scrape MUST fail!
        report, _ = self.run_gate(ksm_opts={"watch": {"split_delete_scrapes": True}})
        self.assertFailed(
            report,
            "waiting for deleted objects to leave /metrics while surviving objects remain",
            phase="delete via watch",
        )

    def test_unreadable_ksm_log_fails_gate(self) -> None:
        # P1-5: log read error is NEVER swallowed as ""
        report, _ = self.run_gate(ksm_opts={"relist": {"log_error": "permission denied"}})
        self.assertFailed(report, "cannot read kube-state-metrics log", phase="telemetry and logs")

    def test_shared_mode_refuses_to_approve_replacement_csr_with_different_uid(self) -> None:
        # P1-7: if CSR is replaced by a different UID before approval, NEVER send PUT /approval!
        csr_path = "/apis/certificates.k8s.io/v1/certificatesigningrequests/ksm-t0k3n-csr"
        swapped = {"done": False}

        def swap_csr(method: str, path: str, body: Any, api: FakeApi) -> None:
            if method == "GET" and path == csr_path and not swapped["done"]:
                swapped["done"] = True
                api.store[("certificatesigningrequests", None, "ksm-t0k3n-csr")]["metadata"]["uid"] = "foreign-uid-999"

        api = FakeApi(on_before_request=swap_csr)
        report, _ = self.run_gate(owned=False, api=api)
        self.assertFailed(report, "UID mismatch", phase="mutations via watch")
        self.assertFalse(any(m == "PUT" and p.endswith("/approval") for m, p in api.calls))

    def test_shared_mode_refuses_to_patch_replacement_configmap_with_different_uid(self) -> None:
        # P1-7: if ConfigMap is replaced by a different UID before PATCH, NEVER send PATCH!
        cm_path = "/api/v1/namespaces/ksm-e2e-t0k3n/configmaps/app-config"
        swapped = {"done": False}

        def swap_cm(method: str, path: str, body: Any, api: FakeApi) -> None:
            if method == "GET" and path == cm_path and not swapped["done"]:
                swapped["done"] = True
                api.store[("configmaps", "ksm-e2e-t0k3n", "app-config")]["metadata"]["uid"] = "foreign-cm-uid"

        api = FakeApi(on_before_request=swap_cm)
        report, _ = self.run_gate(owned=False, api=api)
        self.assertFailed(report, "UID mismatch", phase="mutations via watch")
        self.assertFalse(any(m == "PATCH" and p == cm_path for m, p in api.calls))

    def test_lost_post_response_reconciles_and_cleans_up_committed_object(self) -> None:
        # P1-9: POST commits StorageClass then raises TimeoutError; teardown discovers via GET+label and deletes it!
        api = FakeApi(lost_create_response="storageclasses")
        before = set(api.store)
        report, _ = self.run_gate(owned=False, api=api)
        self.assertFailed(report, "transport error", phase="seed (create) via watch")
        self.assertTrue(report["teardown"]["ok"], report["teardown"])
        self.assertEqual(set(api.store), before)

    def test_lost_post_response_leaves_foreign_object_alone(self) -> None:
        # P1-9: if a foreign object without our RUN_LABEL_KEY sits at the same name, reconciliation leaves it untouched!
        api = FakeApi()
        api._put(
            ("storageclasses", None, "ksm-t0k3n-sc"),
            {
                "apiVersion": "storage.k8s.io/v1",
                "kind": "StorageClass",
                "metadata": {"name": "ksm-t0k3n-sc", "labels": {mod.RUN_LABEL_KEY: "other-run"}},
            },
        )
        state = mod.RunState()
        intent = mod.CreateIntent("storageclasses", "ksm-t0k3n-sc", None, (mod.RUN_LABEL_KEY, "ksm-t0k3n"))
        state.pending_creates.append(intent)
        res = mod._reconcile_intent(api, state, intent)
        # R4 P1-8: left untouched, but the ambiguous intent is NOT resolved by a foreign object.
        self.assertEqual((res["ok"], res["outcome"]), (False, "foreign_object_present"))
        self.assertIn(intent, state.pending_creates)
        self.assertEqual(state.created, [])
        self.assertIn(("storageclasses", None, "ksm-t0k3n-sc"), api.store)

    def test_teardown_delete_202_and_409_semantics(self) -> None:
        # P1-10a: 202 Accepted that clears after 2 GETs succeeds cleanly
        api_ok = FakeApi(delete_202_remaining={"storageclasses": 2})
        before = set(api_ok.store)
        report_ok, _ = self.run_gate(owned=False, api=api_ok)
        self.assertEqual(report_ok["verdict"], "prep-pass", report_ok["errors"])
        self.assertTrue(report_ok["teardown"]["ok"])
        self.assertEqual(set(api_ok.store), before)

        # P1-10b: 202 Accepted where object never disappears fails teardown!
        api_stuck = FakeApi(delete_202_remaining={"namespaces": 999})
        report_stuck, _ = self.run_gate(owned=False, api=api_stuck)
        self.assertFailed(report_stuck, "teardown was not clean")
        self.assertFalse(report_stuck["teardown"]["ok"])

        # P1-10c: transient 409 Conflict with SAME UID retries and deletes!
        api_409_retry = FakeApi(delete_409_same_uid_count={"namespaces": 2})
        before_retry = set(api_409_retry.store)
        report_retry, _ = self.run_gate(owned=False, api=api_409_retry)
        self.assertEqual(report_retry["verdict"], "prep-pass", report_retry["errors"])
        self.assertTrue(report_retry["teardown"]["ok"])
        self.assertEqual(set(api_409_retry.store), before_retry)

        # P1-10d: persistent 409 Conflict with SAME UID fails teardown!
        api_409_stuck = FakeApi(delete_409_same_uid_count={"namespaces": 999})
        report_409_stuck, _ = self.run_gate(owned=False, api=api_409_stuck)
        self.assertFailed(report_409_stuck, "teardown was not clean")
        self.assertFalse(report_409_stuck["teardown"]["ok"])

        # P1-10e: 409 Conflict where UID actually changed leaves foreign object alone and succeeds!
        api_409_foreign = FakeApi()
        api_409_foreign._put(
            ("storageclasses", None, "ksm-t0k3n-sc"),
            {"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": "ksm-t0k3n-sc", "uid": "other-uid"}},
        )
        rec = mod.CreatedObject("storageclasses", "ksm-t0k3n-sc", None, "our-old-uid")
        res = mod._delete_and_confirm(api_409_foreign, FakeDeps(api_409_foreign, str(self.tmp)), rec, 2.0, 0.5)
        self.assertEqual((res["ok"], res["confirmed"]), (True, "uid_replaced"))
        self.assertIn(("storageclasses", None, "ksm-t0k3n-sc"), api_409_foreign.store)

    # -- Astra R2 P1-1: claim deleted and confirmed gone before the bound volume ----------

    def test_r2_p1_1_teardown_releases_claim_before_waiting_on_bound_pv(self) -> None:
        api = FakeApi(node_name="existing-node")  # pv_protection=True: Bound PV keeps its finalizer
        before = set(api.store)
        report, _ = self.run_gate(owned=False, api=api)
        self.assertEqual(report["verdict"], "prep-pass", report["errors"])
        self.assertTrue(report["teardown"]["ok"], report["teardown"])
        self.assertEqual(set(api.store), before)
        deletes = [p for m, p in api.calls if m == "DELETE"]
        pvc = "/api/v1/namespaces/ksm-e2e-t0k3n/persistentvolumeclaims/data"
        ns = "/api/v1/namespaces/ksm-e2e-t0k3n"
        pv = "/api/v1/persistentvolumes/ksm-t0k3n-pv"
        self.assertLess(deletes.index(pvc), deletes.index(ns))
        self.assertLess(deletes.index(ns), deletes.index(pv))
        self.assertEqual(deletes.count(pv), 1)
        order = mod.teardown_delete_order([
            mod.CreatedObject("namespaces", "n", None, "u1"),
            mod.CreatedObject("persistentvolumes", "pv", None, "u2"),
            mod.CreatedObject("persistentvolumeclaims", "c", "n", "u3"),
            mod.CreatedObject("volumeattachments", "va", None, "u4"),
        ])
        self.assertEqual([o.name for o in order], ["c", "n", "va", "pv"])

    # -- Astra R2 P1-2: ambiguous creates are re-checked until the settle bound -----------

    def test_r2_p1_2_late_commit_after_first_404_is_found_and_deleted(self) -> None:
        for resource in ("namespaces", "storageclasses"):
            with self.subTest(resource=resource):
                api = FakeApi(late_commit={resource: 3})
                before = set(api.store)
                report, _ = self.run_gate(owned=False, api=api)
                self.assertFailed(report, "transport error", phase="seed (create) via watch")
                self.assertTrue(report["teardown"]["ok"], report["teardown"])
                api.flush_late_commits()  # anything never re-checked would materialize now
                self.assertEqual(set(api.store), before)
                rec = [s for s in report["teardown"]["steps"] if s["name"].startswith(f"reconcile {resource}/")]
                self.assertEqual((len(rec), rec[0]["outcome"]), (1, "discovered_owned"))

    def test_r3_p1_5b_absence_after_the_window_is_never_certified_clean(self) -> None:
        # Astra R3 P1-5(b): a lost POST that never materializes is re-checked for the whole
        # bounded window, then reported unresolved (it may still commit): teardown and gate fail.
        api = FakeApi(late_commit={"storageclasses": 10**9})  # never commits while we look
        before = set(api.store)
        report, deps = self.run_gate(owned=False, api=api)
        self.assertFailed(report, "teardown was not clean")
        self.assertFalse(report["teardown"]["ok"], report["teardown"])
        self.assertFalse(report["counts_for_gate"])
        self.assertEqual(report["teardown"]["unresolved_creates"],
                         [{"resource": "storageclasses", "name": "ksm-t0k3n-sc", "namespace": None}])
        rec = [s for s in report["teardown"]["steps"] if s["name"].startswith("reconcile storageclasses/")][0]
        self.assertEqual((rec["ok"], rec["outcome"], rec["last_outcome"]), (False, "unresolved", "absent_unproven"))
        self.assertGreater(rec["checks"], 10)
        self.assertGreaterEqual(deps.now, mod.CREATE_SETTLE_S)
        api._late.clear()
        self.assertEqual(set(api.store), before)

    def test_r2_p1_2_unresolvable_ambiguity_fails_teardown_and_gate(self) -> None:
        ns_path = "/api/v1/namespaces/ksm-e2e-t0k3n"
        api = FakeApi(late_commit={"namespaces": 10**9}, get_status_paths={ns_path: 503})
        report, _ = self.run_gate(owned=False, api=api)
        self.assertFailed(report, "teardown was not clean")
        self.assertFalse(report["teardown"]["ok"])
        self.assertEqual(report["teardown"]["unresolved_creates"],
                         [{"resource": "namespaces", "name": "ksm-e2e-t0k3n", "namespace": None}])
        rec = [s for s in report["teardown"]["steps"] if s["name"].startswith("reconcile namespaces/")][0]
        self.assertEqual(rec["outcome"], "unresolved")
        self.assertIn("may exist", rec["error"])

    # -- Astra R2 P1-6: both KSM processes read the one pinned kubeconfig ----------------

    def test_r2_p1_6_watch_and_relist_use_the_same_pinned_kubeconfig(self) -> None:
        for owned in (True, False):
            with self.subTest(owned=owned):
                report, deps = self.run_gate(owned=owned)
                self.assertEqual(report["verdict"], "prep-pass", report["errors"])
                self.assertEqual([lbl for lbl, _ in deps.ksm_kubeconfigs], ["watch", "relist"])
                (_, kw), (_, kr) = deps.ksm_kubeconfigs
                self.assertIs(kw, kr)  # one sealed memfd for both instances
                self.assertIsInstance(kw, mod.SealedKubeconfig)
                self.assertEqual(report["target"]["ksm_kubeconfig"], kw.describe())
                self.assertEqual(report["target"]["ksm_kubeconfig_sha256"], kw.sha256)
                self.assertEqual(kw.fd, -1, "sealed kubeconfig FD must be closed by teardown")
                self.assertEqual(report["target"]["server"], deps.api.kubeconfig_info.server)

    # -- Astra R2 P1-5: in-process SIGTERM during teardown ---------------------------------

    def test_r2_p1_5_teardown_signal_marks_report_interrupted(self) -> None:
        self.assertTrue(_k_p1_5_teardown_signal(mod))

    def test_already_crashed_server_rc17_fails_teardown_and_gate(self) -> None:
        # P1-12: server crashed with rc=17 before SIGTERM -> teardown & gate FAIL!
        report, _ = self.run_gate(server_crash_rc_on_teardown=17)
        self.assertFailed(report, "teardown was not clean")
        stop_steps = [s for s in report["teardown"]["steps"] if s["name"] == f"stop {mod.SERVER_BIN}"]
        self.assertEqual(len(stop_steps), 1)
        self.assertFalse(stop_steps[0]["ok"])
        self.assertTrue(stop_steps[0].get("already_exited"))

    def test_forced_sigkill_server_fails_teardown_and_gate(self) -> None:
        # P1-12: server requiring SIGKILL fails shutdown check!
        report, _ = self.run_gate(
            server_stop_result={"stopped": True, "signal": "SIGKILL", "graceful": False, "ok": False}
        )
        self.assertFailed(report, "teardown was not clean")
        self.assertFalse(report["teardown"]["ok"])

    def test_non_rustkube_target_is_refused_before_any_write(self) -> None:
        api = FakeApi(version=UPSTREAM_VERSION)
        report, deps = self.run_gate(owned=False, api=api)
        self.assertFailed(report, "refusing non-RustKube target", verdict="refused", phase="target")
        self.assertEqual([m for m, _ in api.calls if m != "GET"], [])
        self.assertEqual(deps.ksms, [])

    def test_single_list_error_fails_fast(self) -> None:
        report, _ = self.run_gate(ksm_opts={"watch": {"list_errors": {"*v1.Pod": 1}}})
        self.assertFailed(report, 'kube_state_metrics_list_total{result="error"} = 1',
                          phase="watch instance: initial sync")

    def test_single_watch_error_fails_fast(self) -> None:
        report, _ = self.run_gate(ksm_opts={"watch": {"watch_errors": {"*v1.VolumeAttachment": 1}}})
        self.assertFailed(report, "*v1.VolumeAttachment: kube_state_metrics_watch_total",
                          phase="watch instance: initial sync")

    def test_relist_instance_error_fails(self) -> None:
        report, _ = self.run_gate(ksm_opts={"relist": {"list_errors": {"*v1.Secret": 1}}})
        self.assertFailed(report, "(relist) reflector errors", phase="relist instance")

    def test_disabled_collector_fails_sync(self) -> None:
        report, _ = self.run_gate(ksm_opts={"watch": {"drop_types": ("*v1.Lease",)}})
        self.assertFailed(report, "leases (*v1.Lease): no successful watch", phase="watch instance: initial sync")

    def test_missing_metric_family_fails(self) -> None:
        report, _ = self.run_gate(ksm_opts={"watch": {"hide": ("kube_ingress_info",)}})
        self.assertFailed(report, "missing kube_ingress_info", phase="seed (create) via watch")

    def test_watch_that_never_delivers_fails(self) -> None:
        report, _ = self.run_gate(ksm_opts={"watch": {"freeze": True}})
        self.assertFailed(report, "missing kube_pod_info", phase="seed (create) via watch")

    def test_stale_updates_fail(self) -> None:
        report, _ = self.run_gate(ksm_opts={"watch": {"ignore_updates": True}})
        self.assertFailed(report, "kube_deployment_spec_replicas", phase="mutations via watch")
        self.assertFalse(report["mutations"][0]["ok"])
        report, _ = self.run_gate(ksm_opts={"watch": {"ignore_updates": ("cronjobs",)}})
        self.assertFailed(report, "kube_cronjob_spec_suspend", phase="mutations via watch")
        self.assertEqual([m["ok"] for m in report["mutations"]], [True, True, True, True, False])

    def test_relist_missing_family_fails(self) -> None:
        report, _ = self.run_gate(ksm_opts={"relist": {"hide": ("kube_statefulset_replicas",)}})
        self.assertFailed(report, "[relist] missing kube_statefulset_replicas", phase="relist instance")

    def test_relist_that_misses_deletes_fails(self) -> None:
        report, _ = self.run_gate(ksm_opts={"relist": {"freeze": True}})
        self.assertFailed(report, "[relist] still present", phase="delete via watch")

    def test_missed_deletes_fail(self) -> None:
        report, _ = self.run_gate(ksm_opts={"watch": {"ignore_deletes": True}})
        self.assertFailed(report, "still present kube_configmap_info", phase="delete via watch")

    def test_unserved_resource_fails_discovery(self) -> None:
        report, deps = self.run_gate(api=FakeApi(unserved=("mutatingadmissionpolicies",)))
        self.assertFailed(report, "admissionregistration.k8s.io/v1/mutatingadmissionpolicies", phase="discovery")
        self.assertEqual(deps.ksms, [])

    def test_dead_ksm_fails(self) -> None:
        report, _ = self.run_gate(ksm_opts={"watch": {"die_after": 3}})
        self.assertFailed(report, "(watch) died")

    def test_malformed_metrics_fail(self) -> None:
        report, _ = self.run_gate(ksm_opts={"watch": {"malformed": True}})
        self.assertFailed(report, "malformed /metrics")

    def test_logged_reflector_failure_fails(self) -> None:
        report, _ = self.run_gate(ksm_opts={"relist": {"log": "E1205 reflector.go:1] Failed to watch *v1.Pod\n"}})
        self.assertFailed(report, "logged list/watch failures", phase="telemetry and logs")

    def test_wrong_ksm_version_or_defaults(self) -> None:
        report, _ = self.run_gate(version_text="kube-state-metrics, version v2.19.0\n")
        self.assertFailed(report, "want v2.20.0", phase="kube-state-metrics binary")
        report, _ = self.run_gate(help_resources=sorted(TYPES)[1:])
        self.assertFailed(report, "stock default collectors", phase="kube-state-metrics binary")

    def test_wrong_build_info_version_fails(self) -> None:
        report, _ = self.run_gate(ksm_opts={"watch": {"build_version": "v0.0.1"}})
        self.assertFailed(report, "kube_state_metrics_build_info version")

    def test_create_failure_still_tears_down_and_cleans_up(self) -> None:
        api = FakeApi(fail_create="ingresses")
        before = set(api.store)
        report, _ = self.run_gate(owned=False, api=api)
        self.assertFailed(report, "create ingresses/web: HTTP 422", phase="seed (create) via watch")
        self.assertTrue(report["teardown"]["ok"])
        self.assertEqual(set(api.store), before)

    def test_dirty_teardown_fails_an_otherwise_passing_run_and_keeps_workdir(self) -> None:
        # P1-12: when stopping a process fails (stopped=False), do NOT remove workdir!
        report, deps = self.run_gate(server_stop_ok=False, expect_workdir_kept=True)
        self.assertFailed(report, "teardown was not clean")
        self.assertTrue(all(p["ok"] for p in report["phases"]))
        rm_steps = [s for s in report["teardown"]["steps"] if s["name"] == "remove work dir"]
        self.assertEqual(len(rm_steps), 1)
        self.assertFalse(rm_steps[0]["ok"])
        self.assertTrue(rm_steps[0].get("skipped"))
        self.assertTrue(deps.workdirs[0].exists())

    def test_unexpected_exception_is_an_error_with_teardown(self) -> None:
        api = FakeApi()
        api.request = None  # type: ignore[assignment]
        report, _ = self.run_gate(api=api)
        self.assertEqual(report["verdict"], "error")
        self.assertTrue(report["teardown"]["ok"])

    def test_main_exit_codes_and_report(self) -> None:
        out = self.tmp.parent / f"{self.tmp.name}-report.json"
        try:
            for api, code, verdict in ((FakeApi(), 0, "prep-pass"), (FakeApi(version=UPSTREAM_VERSION), 3, "refused"),
                                       (FakeApi(unserved=("leases",)), 1, "fail")):
                with self.subTest(verdict=verdict):
                    deps = FakeDeps(api, str(self.tmp))
                    argv = ["--kubeconfig", "/nonexistent/kc", "--report-out", str(out),
                            "--startup-timeout", "5", "--sync-timeout", "5", "--converge-timeout", "5"]
                    self.assertEqual(mod.main(argv, deps), code)
                    rep = json.loads(out.read_text())
                    self.assertEqual((rep["node"], rep["verdict"]), (mod.NODE_ID, verdict))
                    self.assertFalse(rep["counts_for_gate"])
        finally:
            out.unlink(missing_ok=True)
        self.assertEqual(mod.main(["--kubeconfig", "x", "--sync-timeout", "0"]), mod.EXIT_ERROR)

    def test_cli_requires_exactly_one_target(self) -> None:
        for argv in ([], ["--bin-dir", "a", "--kubeconfig", "b"]):
            with self.assertRaises(SystemExit):
                mod.parse_args(argv)
        args = mod.parse_args(["--bin-dir", "target/release", "--fake-runtime"])
        cfg = mod.config_from_args(args)
        self.assertEqual((cfg.bin_dir, cfg.storage, cfg.kubeconfig), ("target/release", "durable", None))


# ---------------------------------------------------------------------------
# -O / -OO compatibility
# ---------------------------------------------------------------------------


class OptimizationLevels(unittest.TestCase):
    def test_harness_has_no_bare_asserts(self) -> None:
        tree = ast.parse(MOD_PATH.read_text(encoding="utf-8"))
        asserts = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(asserts, [])
        own = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        self.assertEqual([n.lineno for n in ast.walk(own) if isinstance(n, ast.Assert)], [])

    def test_verdicts_hold_under_every_optimization_level(self) -> None:
        probe = (
            "import sys; sys.path.insert(0, sys.argv[1]); import test_kube_state_metrics as m\n"
            "try:\n    m.check(False, 'x')\nexcept m.VerificationError:\n    pass\nelse:\n    sys.exit(10)\n"
            "t = 'kube_state_metrics_list_total{resource=\"*v1.Pod\",result=\"error\"} 1\\n'\n"
            "r = m.analyze_telemetry(m.parse_exposition(t), {'pods': '*v1.Pod'})\n"
            "sys.exit(0 if len(r['errors']) == 1 else 11)\n"
        )
        for flags in ([], ["-O"], ["-OO"]):
            with self.subTest(flags=flags):
                cp = subprocess.run([sys.executable, *flags, "-c", probe, str(TOOLS_DIR)], capture_output=True,
                                    timeout=60, check=False)
                self.assertEqual(cp.returncode, 0, cp.stderr.decode())

    def test_cli_help_works_without_docstrings(self) -> None:
        cp = subprocess.run([sys.executable, "-OO", str(MOD_PATH), "--help"], capture_output=True, timeout=60,
                            check=False)
        self.assertEqual(cp.returncode, 0, cp.stderr.decode())
        self.assertIn(b"--kubeconfig", cp.stdout)


# ---------------------------------------------------------------------------
# Astra R3 P1-1..P1-8 regressions
# ---------------------------------------------------------------------------


class AstraR3(TmpCase):
    # -- P1-1: never descend into a same-device bind mount ------------------------------

    def test_r3_p1_1_bind_mount_sharing_st_dev_is_never_descended(self) -> None:
        self.assertTrue(_k_r3_p1_1_bind_mount_not_descended(mod))

    def test_r3_p1_1_mount_id_is_read_from_the_opened_fd_and_fails_closed(self) -> None:
        fd = os.open(self.tmp, os.O_RDONLY | os.O_DIRECTORY)
        (self.tmp / "sub").mkdir()
        sub = os.open(self.tmp / "sub", os.O_RDONLY | os.O_DIRECTORY)
        try:
            self.assertIsInstance(mod._fd_mount_id(fd), int)
            self.assertEqual(mod._fd_mount_id(fd), mod._fd_mount_id(sub))
        finally:
            os.close(sub)
            os.close(fd)
        self.assertTrue(_k_r3_p1_1_mount_id_fail_closed(mod))
        self.assertTrue(_k_r3_p1_1_fdinfo_without_mnt_id(mod))

    # -- P1-2: rmdir success is proven on the still-open pinned FD ---------------------

    def test_r3_p1_2_empty_replacement_swapped_in_before_final_rmdir(self) -> None:
        self.assertTrue(_k_r3_p1_2_final_rmdir_swap(mod))

    def test_r3_p1_2_empty_replacement_swapped_in_before_child_rmdir(self) -> None:
        self.assertTrue(_k_r3_p1_2_child_rmdir_swap(mod))

    # -- P1-3: TLS credentials and the KSM kubeconfig stay bound to pinned FDs ---------

    def test_r3_p1_3_tls_credentials_are_written_only_via_the_pinned_dir_fd(self) -> None:
        self.assertTrue(_k_r3_p1_3_tls_via_pinned_fd(mod))
        pin = mod.make_workdir(str(self.tmp))
        self.addCleanup(mod.close_workdir_pin, pin)
        victim = self.tmp / "victim"
        victim.write_bytes(b"safe")
        (pin.path / "tls-client.crt").symlink_to(victim)
        info = mod.KubeconfigInfo("https://127.0.0.1:1", "127.0.0.1", 1, None, b"CERT", b"KEY", None, True)
        with mock.patch("ssl.SSLContext.load_cert_chain") as load:
            with self.assertRaises(OSError):
                mod.build_ssl_context(info, pin)
        load.assert_not_called()
        self.assertEqual(victim.read_bytes(), b"safe")

    def test_r3_p1_3_csr_seed_key_is_never_written_by_pathname(self) -> None:
        self.assertTrue(_k_r3_p1_3_csr_key_not_written(mod))

    def test_r3_p1_3_ksm_reads_the_sealed_fd_and_never_a_pathname(self) -> None:
        self.assertTrue(_k_r3_p1_3_ksm_reads_pinned_fd(mod))

    def test_r3_p1_3_launch_refuses_an_fd_that_changed_identity(self) -> None:
        self.assertTrue(_k_r3_p1_3_launch_verifies_identity(mod))
        with self.assertRaises(mod.GateError):
            mod.start_ksm_process(self.tmp / "ksm", self.tmp / "kc", self.tmp, "watch", 1)  # type: ignore[arg-type]

    # -- P1-4: ECHILD during shutdown aborts every further killpg ----------------------

    def test_r3_p1_4_leader_reaped_after_sigterm_stops_all_group_signals(self) -> None:
        self.assertTrue(_k_r3_p1_4_lost_after_sigterm(mod))

    def test_r3_p1_4_leader_reaped_after_sigkill_stops_all_group_signals(self) -> None:
        self.assertTrue(_k_r3_p1_4_lost_after_sigkill(mod))

    def test_r3_p1_4_wait_reports_three_states(self) -> None:
        live = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertEqual(mod._wait_leader_exit(live, 0.05), mod.LEADER_RUNNING)
        finally:
            live.kill()
            live.wait(timeout=5)
        self.assertEqual(mod._wait_leader_exit(live, 0.05), mod.LEADER_LOST)  # reaped by Popen.wait
        zombie = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertEqual(mod._wait_leader_exit(zombie, 10), mod.LEADER_EXITED_UNREAPED)
        os.waitpid(zombie.pid, 0)  # reaped behind Popen's back -> ECHILD
        self.assertEqual(mod._wait_leader_exit(zombie, 0.05), mod.LEADER_LOST)
        zombie.wait(timeout=5)

    # -- P1-5: ambiguous creates are never certified clean without seeing the object ---

    def test_r3_p1_5a_own_label_without_uid_stays_unresolved(self) -> None:
        self.assertTrue(_k_r3_p1_5a_own_label_without_uid(mod))

        class NoUidApi(FakeApi):
            def request(self, method: str, path: str, body: Any = None, content_type: str = "application/json",
                        timeout: float = 15.0) -> tuple[int, Any]:
                status, data = super().request(method, path, body, content_type=content_type, timeout=timeout)
                if method == "GET" and path.endswith("/storageclasses/ksm-t0k3n-sc") and isinstance(data, dict):
                    (data.get("metadata") or {}).pop("uid", None)
                return status, data

        gate = GateRuns(methodName="test_owned_server_happy_path")
        gate.tmp = self.tmp
        report, _ = gate.run_gate(owned=False, api=NoUidApi(lost_create_response="storageclasses"))
        self.assertEqual(report["verdict"], "fail")
        self.assertFalse(report["teardown"]["ok"])
        self.assertEqual(report["teardown"]["unresolved_creates"],
                         [{"resource": "storageclasses", "name": "ksm-t0k3n-sc", "namespace": None}])
        rec = [s for s in report["teardown"]["steps"] if s["name"].startswith("reconcile storageclasses/")][0]
        self.assertEqual(rec["last_outcome"], "owned_without_uid")

    def test_r3_p1_5b_absence_after_the_window_fails_teardown(self) -> None:
        self.assertTrue(_k_r3_p1_5b_absence_never_certified(mod))

    # -- P1-6: signals stay deferred through verdict + publication ---------------------

    def test_r3_p1_6_teardown_signal_overrides_fail_and_refused_verdicts(self) -> None:
        self.assertTrue(_k_r3_p1_6_signal_overrides_verdict(mod))
        with _noop_sigterm():
            base = self.tmp / "wb"
            base.mkdir()

            class D(FakeDeps):
                def remove_workdir(self, pin: Any) -> dict[str, Any]:
                    os.kill(os.getpid(), signal.SIGTERM)
                    return super().remove_workdir(pin)

            rc, rep = _run_main(mod, self.tmp, D(FakeApi(version=UPSTREAM_VERSION), str(base)))
        self.assertEqual((rc, rep["verdict"], rep["exit_code"], rep["signal"]), (143, "error", 143, "SIGTERM"))
        self.assertTrue(rep["interrupted"])
        self.assertFalse(rep["counts_for_gate"])

    def test_r3_p1_6_signal_during_report_publication_is_published(self) -> None:
        self.assertTrue(_k_r3_p1_6_signal_during_publication(mod))

    def test_r3_p1_6_signal_after_commit_is_absorbed_consistently(self) -> None:
        self.assertTrue(_k_r3_p1_6_late_signal_absorbed(mod))
        self.assertTrue(_k_r3_p1_6_absorb_mode(mod))

    # -- P1-7: directory fsync after os.replace ----------------------------------------

    def test_r3_p1_7_report_directory_is_fsynced_after_replace(self) -> None:
        out = self.tmp / "rep.json"
        real_fsync, real_replace = os.fsync, os.replace
        events: list[str] = []

        def fsync(fd: int) -> None:
            events.append("dir-fsync" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file-fsync")
            real_fsync(fd)

        def replace(*a: Any, **kw: Any) -> None:
            events.append("replace")
            real_replace(*a, **kw)

        with mock.patch.object(os, "fsync", fsync), mock.patch.object(os, "replace", replace):
            mod.write_report({"verdict": "prep-pass", "errors": []}, str(out))
        self.assertEqual(events, ["file-fsync", "replace", "dir-fsync"])
        self.assertTrue(_k_r3_p1_7_dir_fsync_propagates(mod))
        self.assertTrue(_k_r3_p1_7_no_pass_left_on_disk(mod))

    # -- P1-8: strict kubeconfig structure ---------------------------------------------

    def test_r3_p1_8_flow_mappings_and_yaml_tricks_are_refused(self) -> None:
        self.assertTrue(_k_r3_p1_8_flow_mapping(mod))
        self.assertTrue(_k_r3_p1_8_duplicate_keys(mod))
        self.assertTrue(_k_r3_p1_8_nested_keys_checked(mod))
        self.assertTrue(_k_r3_p1_8_allowlist(mod))
        self.assertTrue(_k_r3_p1_8_tagged_key(mod))
        srv = "    server: https://127.0.0.1:6443\n"
        for bad in (
            srv + "    token: &t abc\n",
            srv + "    token: *t\n",
            srv + "    token: !!str abc\n",
            srv + "    token: |\n      abc\n",
            srv + "    token: >\n      abc\n",
            "---\n" + srv,
            srv + "---\n    token: b\n",
            srv + "\ttoken: abc\n",
            srv + "    token:\tabc\n",
            srv + "    <<: {token: x}\n",
            srv + "    token: [a, b]\n",
            srv + "    token: a: b\n",
            srv + "    token: 'abc\n",
            srv + '    token: "a\\x41"\n',
            srv + "    token: 'a' junk\n",
            srv + "  token: abc\n",
            srv + "      token: abc\n",
            srv + "    users:\n    - - nested\n",
            srv + "    users:\n    -\n      user: {}\n",
            srv + "    just a scalar line\n",
            _KC_OK.replace("    server:", "    proxy-url: http://p\n    server:"),
            _KC_OK.replace("  context:\n", "  context:\n    as-uid: \"0\"\n"),
            _KC_OK.replace("    client-key-data: S0VZ\n", "    client-key-data: S0VZ\n    exec:\n      command: x\n"),
            _KC_OK + "users:\n- name: other\n",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(mod.GateError):
                    mod.parse_kubeconfig_text(bad, self.tmp)

    def test_r3_p1_8_real_world_block_kubeconfigs_still_parse(self) -> None:
        info = mod.parse_kubeconfig_text(_KC_OK, self.tmp)
        self.assertEqual((info.server, info.ca_pem, info.client_cert_pem, info.client_key_pem),
                         ("https://127.0.0.1:6443", b"CA", b"CERT", b"KEY"))
        k3s_style = (
            "# k3s-style, CRLF line endings, comments and empty flow preferences\r\n"
            "apiVersion: v1\r\nclusters:\r\n- cluster:\r\n    certificate-authority-data: Q0E=\r\n"
            "    server: 'https://[::1]:6443'   # loopback\r\n  name: default\r\ncontexts:\r\n- context:\r\n"
            "    cluster: default\r\n    user: default\r\n  name: default\r\ncurrent-context: default\r\n"
            "kind: Config\r\npreferences: {}\r\nusers:\r\n- name: default\r\n  user:\r\n"
            '    token: "abc.def"\r\n'
        )
        info2 = mod.parse_kubeconfig_text(k3s_style, self.tmp)
        self.assertEqual((info2.host, info2.port, info2.token, info2.ca_pem), ("::1", 6443, "abc.def", b"CA"))
        doc = mod.parse_kubeconfig_yaml("a:\n  b:\n  - x\n  - 'y''z'\n  c: \"q\\\"r\"\nd: []\n")
        self.assertEqual(doc, {"a": {"b": ["x", "y'z"], "c": 'q"r'}, "d": []})


class AstraR4(TmpCase):
    # -- P1-1: one continuous deferred-by-default signal guard ---------------------------

    def test_r4_p1_1_signals_only_raise_inside_the_cancellable_window(self) -> None:
        self.assertTrue(_k_r4_p1_1_deferred_outside_window(mod))

    def test_r4_p1_1_signal_inside_a_teardown_step_never_escapes(self) -> None:
        self.assertTrue(_k_r4_p1_1_signal_inside_teardown_step(mod))

    def test_r4_p1_1_signal_at_finally_entry_is_deferred(self) -> None:
        self.assertTrue(_k_r4_p1_1_signal_as_window_closes(mod))

    def test_r4_p1_1_exit_transition_is_atomic(self) -> None:
        self.assertTrue(_k_r4_p1_1_atomic_exit_transition(mod))
        self.assertTrue(_k_r3_p1_6_absorb_mode(mod))

    # -- P1-2: kernel-blocked commit section ------------------------------------------

    def test_r4_p1_2_signal_during_the_pre_replace_lstat_is_published(self) -> None:
        self.assertTrue(_k_r4_p1_2_signal_during_commit_lstat(mod))

    def test_r4_p1_2_replace_and_dir_fsync_run_kernel_blocked(self) -> None:
        self.assertTrue(_k_r4_p1_2_commit_is_kernel_blocked(mod))

    def test_r4_p1_2_post_commit_signal_is_drained_before_unblocking(self) -> None:
        self.assertTrue(_k_r4_p1_2_post_commit_signal_drained(mod))

    # -- P1-3: credentials come only from the resolved current-context ------------------

    def test_r4_p1_3_inactive_user_token_is_never_used(self) -> None:
        self.assertTrue(_k_r4_p1_3_active_context_only(mod))
        info = mod.parse_kubeconfig_text(_KC_MULTI, self.tmp)
        self.assertIsNone(info.token)
        self.assertNotIn(b"INACTIVE-SECRET", mod.render_pinned_kubeconfig(info))
        active_admin = _KC_MULTI.replace("current-context: active\n", "current-context: inactive\n")
        info2 = mod.parse_kubeconfig_text(active_admin, self.tmp)
        self.assertEqual((info2.server, info2.token, info2.ca_pem, info2.client_cert_pem),
                         ("https://127.0.0.9:9999", "INACTIVE-SECRET", b"CA", b"CERT"))

    def test_r4_p1_3_missing_or_ambiguous_references_are_refused(self) -> None:
        self.assertTrue(_k_r4_p1_3_unresolved_or_ambiguous_refused(mod))

    # -- P1-4: no whitespace before a mapping key's colon ------------------------------

    def test_r4_p1_4_space_before_colon_is_refused(self) -> None:
        self.assertTrue(_k_r4_p1_4_space_before_colon(mod))
        for bad in ("as : admin\n", "user :\n", "token: a\ntoken : b\n"):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(mod.GateError, "whitespace before ':'"):
                    mod.parse_kubeconfig_yaml(bad)
        # Values may still contain ` :`-free text and quoted keys keep working.
        self.assertEqual(mod.parse_kubeconfig_yaml('"as": admin\nb: c d\n'), {"as": "admin", "b": "c d"})

    # -- P1-5: one kernel-sealed memfd for both KSM instances --------------------------

    def test_r4_p1_5_memfd_is_sealed_against_in_place_rewrites(self) -> None:
        self.assertTrue(_k_r4_p1_5_memfd_sealed_against_rewrite(mod))

    def test_r4_p1_5_unsealed_or_swapped_memfd_is_refused(self) -> None:
        self.assertTrue(_k_r4_p1_5_unsealed_memfd_refused(mod))
        self.assertTrue(_k_r4_p1_5_digest_checked(mod))

    def test_r4_p1_5_watch_and_relist_read_identical_bytes_from_offset_zero(self) -> None:
        self.assertTrue(_k_r4_p1_5_watch_and_relist_read_same_rewound(mod))

    # -- P1-6: a leader lost before teardown is never "stopped" -------------------------

    def test_r4_p1_6_initially_lost_leader_fails_stop(self) -> None:
        self.assertTrue(_k_r4_p1_6_lost_before_teardown_not_stopped(mod))

    def test_r4_p1_6_teardown_keeps_workdir(self) -> None:
        self.assertTrue(_k_r4_p1_6_teardown_preserves_workdir(mod))

    # -- P1-7: strict UID validation on the direct POST path ---------------------------

    def test_r4_p1_7_post_with_invalid_uid_keeps_intent_and_is_a_protocol_error(self) -> None:
        self.assertTrue(_k_r4_p1_7_post_uid_strict(mod))
        for bad in (0, 7, {"a": 1}, [], "", None, False):
            self.assertFalse(mod.valid_uid(bad), bad)
        self.assertTrue(mod.valid_uid("4b1c"))

    def test_r4_p1_7_gate_settles_numeric_uid_create_by_get_and_cleans_up(self) -> None:
        class NumericUidApi(FakeApi):
            def request(self, method: str, path: str, body: Any = None, content_type: str = "application/json",
                        timeout: float = 15.0) -> tuple[int, Any]:
                status, data = super().request(method, path, body, content_type=content_type, timeout=timeout)
                if method == "POST" and path.endswith("/storageclasses") and isinstance(data, dict):
                    data = copy.deepcopy(data)
                    data["metadata"]["uid"] = 12345
                return status, data

        api = NumericUidApi()
        before = set(api.store)
        gate = GateRuns(methodName="test_owned_server_happy_path")
        gate.tmp = self.tmp
        report, _ = gate.run_gate(owned=False, api=api)
        self.assertEqual(report["verdict"], "fail")
        self.assertTrue(any("protocol error" in e for e in report["protocol_errors"]), report)
        self.assertTrue(report["teardown"]["ok"], report["teardown"])
        rec = [s for s in report["teardown"]["steps"] if s["name"].startswith("reconcile storageclasses/")]
        self.assertEqual(rec[0]["outcome"], "discovered_owned")
        self.assertEqual(set(api.store), before)

    # -- P1-8: a foreign object never resolves an ambiguous POST -----------------------

    def test_r4_p1_8_foreign_object_keeps_intent_unresolved(self) -> None:
        self.assertTrue(_k_r4_p1_8_foreign_object_never_resolves(mod))

    # -- P1-9: retraction failures are surfaced, never suppressed ----------------------

    def test_r4_p1_9_retraction_outcomes_are_reported(self) -> None:
        self.assertTrue(_k_r4_p1_9_retraction_outcomes(mod))

    def test_r4_p1_9_successful_retraction(self) -> None:
        self.assertTrue(_k_r4_p1_9_successful_retraction(mod))

    def test_r4_p1_9_read_only_retraction_failure(self) -> None:
        self.assertTrue(_k_r4_p1_9_read_only_retraction_failure(mod))


class AstraR5(TmpCase):
    # -- P1-1: the teardown read-and-clear of the pending signal is atomic --------------

    def test_r5_p1_1_sigterm_between_read_and_clear_is_never_discarded(self) -> None:
        self.assertTrue(_k_r5_p1_1_take_pending_is_atomic(mod))

    # -- P1-2: a namespace holding foreign / unresolved objects is never deleted ---------

    def test_r5_p1_2_unresolved_namespaced_create_preserves_the_namespace(self) -> None:
        self.assertTrue(_k_r5_p1_2_namespace_preserved_for_unresolved_create(mod))

    def test_r5_p1_2_foreign_uid_in_the_namespace_preserves_it(self) -> None:
        self.assertTrue(_k_r5_p1_2_namespace_preserved_for_uid_replaced(mod))

    def test_r5_p1_2_post_409_preserves_the_namespace(self) -> None:
        state = mod.RunState()
        obj = mod.SeedObject("configmaps", "cm", "ksm-ns", {"metadata": {"name": "cm", "labels": {_R4_LABEL[0]: "x"}}})
        with self.assertRaises(mod.VerificationError):
            mod._create(_StubApi(409, {"message": "AlreadyExists"}), state, obj, lambda: 0.0)
        self.assertEqual(list(state.preserved_namespaces), ["ksm-ns"])
        self.assertEqual(state.pending_creates, [])

    # -- P1-3: a malformed live UID never certifies a deletion --------------------------

    def test_r5_p1_3_malformed_uid_after_202_fails_closed(self) -> None:
        self.assertTrue(_k_r5_p1_3_malformed_uid_after_202(mod))

    def test_r5_p1_3_malformed_uid_after_409_fails_closed(self) -> None:
        self.assertTrue(_k_r5_p1_3_malformed_uid_after_409(mod))

    def test_r5_p1_3_malformed_uid_is_a_recorded_protocol_error(self) -> None:
        self.assertTrue(_k_r5_p1_3_protocol_error_recorded(mod))

    # -- P1-4: YAML null semantics ------------------------------------------------------

    def test_r5_p1_4_unquoted_null_current_context_is_unset(self) -> None:
        self.assertTrue(_k_r5_p1_4_unquoted_null_context_refused(mod))
        with self.assertRaisesRegex(mod.GateError, "no current-context"):
            mod.parse_kubeconfig_text(kc_doc().replace("current-context: rk\n", "current-context: ~\n"), self.tmp)

    def test_r5_p1_4_null_mapping_keys_are_refused(self) -> None:
        self.assertTrue(_k_r5_p1_4_null_key_refused(mod))

    # -- P1-5: server URL userinfo never connects, reports or leaks ---------------------

    def test_r5_p1_5_userinfo_server_url_is_refused_without_echoing_it(self) -> None:
        self.assertTrue(_k_r5_p1_5_userinfo_url_refused(mod))
        self.assertEqual(mod.redact_url("https://a:b@h:1/p?q"), "https://***@h:1/p?q")
        self.assertEqual(mod.redact_url("https://h:1/p"), "https://h:1/p")
        self.assertTrue(mod.url_has_userinfo("https://@h"))
        self.assertFalse(mod.url_has_userinfo("https://h:1/a@b"))

    def test_r5_p1_5_ksm_kubeconfig_never_carries_userinfo(self) -> None:
        self.assertTrue(_k_r5_p1_5_render_refuses_userinfo(mod))

    def test_r5_p1_5_userinfo_never_reaches_the_report(self) -> None:
        self.assertTrue(_k_r5_p1_5_userinfo_never_reported(mod))

    # -- P1-6: both launches exec the sealed, verified executable bytes -----------------

    def test_r5_p1_6_swapped_on_disk_binary_never_runs(self) -> None:
        self.assertTrue(_k_r5_p1_6_both_launches_exec_sealed_bytes(mod))

    def test_r5_p1_6_launch_reverifies_the_exec_memfd(self) -> None:
        self.assertTrue(_k_r5_p1_6_launch_reverifies_exec_memfd(mod))
        with self.assertRaises(mod.GateError):
            mod.start_ksm_process(self.tmp / "ksm", mod.materialize_pinned_kubeconfig(PLAIN_INFO), self.tmp,
                                  "watch", 1)  # type: ignore[arg-type]

    def test_r5_p1_6_sealing_verifies_the_pinned_digest(self) -> None:
        self.assertTrue(_k_r5_p1_6_seal_checks_digest(mod))

    def test_r5_p1_6_real_deps_seal_and_self_report_via_memfd(self) -> None:
        self.assertTrue(_k_r5_p1_6_real_deps_seal_and_self_report(mod))

    def test_r5_p1_6_teardown_closes_the_exec_memfd(self) -> None:
        self.assertTrue(_k_r5_p1_6_teardown_closes_exec_memfd(mod))

    # -- P1-7: a failed group kill is never a successful stop ---------------------------

    def test_r5_p1_7_zombie_leader_group_kill_eperm(self) -> None:
        self.assertTrue(_k_r5_p1_7_zombie_group_kill_eperm(mod))

    def test_r5_p1_7_straggler_kill_eperm(self) -> None:
        self.assertTrue(_k_r5_p1_7_straggler_kill_eperm(mod))

    def test_r5_p1_7_forced_sigkill_eperm(self) -> None:
        self.assertTrue(_k_r5_p1_7_sigkill_eperm(mod))

    def test_r5_p1_7_teardown_keeps_workdir_after_failed_group_kill(self) -> None:
        self.assertTrue(_k_r5_p1_7_teardown_keeps_workdir(mod))

    # -- P1-8: publications to one destination are serialized ---------------------------

    def test_r5_p1_8_two_writer_interleaving_is_serialized(self) -> None:
        self.assertTrue(_k_r5_p1_8_publishers_serialized(mod))

    def test_r5_p1_8_retraction_never_touches_another_writers_report(self) -> None:
        self.assertTrue(_k_r5_p1_8_retraction_never_touches_foreign_report(mod))

    # -- P1-9: durability failure handled before any diagnostic write --------------------

    def test_r5_p1_9_closed_stderr_never_prevents_retraction(self) -> None:
        self.assertTrue(_k_r5_p1_9_retraction_before_diagnostics(mod))

    def test_r5_p1_9_log_never_raises(self) -> None:
        for broken in (_BrokenStderr(self.tmp / "x"), None):
            with contextlib.redirect_stderr(broken):  # type: ignore[type-var]
                mod.log("diagnostic")
        closed = io.StringIO()
        closed.close()
        with contextlib.redirect_stderr(closed):
            mod.log("diagnostic")

    # -- P1-10: newly created report ancestors are durable -------------------------------

    def test_r5_p1_10_new_ancestors_and_parents_fsynced(self) -> None:
        self.assertTrue(_k_r5_p1_10_new_ancestors_fsynced(mod))

    def test_r5_p1_10_raced_symlink_ancestor_refused(self) -> None:
        self.assertTrue(_k_r5_p1_10_new_ancestor_symlink_refused(mod))

    # -- P2: work dir creation + registration deferred -----------------------------------

    def test_r5_p2_sigterm_right_after_workdir_creation_cleans_it_up(self) -> None:
        self.assertTrue(_k_r5_p2_sigterm_after_workdir_creation(mod))


class AstraR6Blockers(TmpCase):
    """Astra R6 P1 regressions (each also guarded by a mutant below)."""

    # -- P1-1: sealing works on CPython 3.12 (no fcntl.F_ADD_SEALS / F_GET_SEALS / F_SEAL_*) --

    def test_r6_p1_1_seals_without_fcntl_seal_constants(self) -> None:
        self.assertTrue(_k_r6_p1_1_seals_without_fcntl_constants(mod))

    # -- P1-2: a namespace never cascades onto another client's replacement object --------

    def test_r6_p1_2_delete_phase_uid_replaced_preserves_the_namespace(self) -> None:
        self.assertTrue(_k_r6_p1_2_delete_phase_uid_replaced_preserves_ns(mod))

    def test_r6_p1_2_unconfirmed_child_delete_preserves_the_namespace(self) -> None:
        self.assertTrue(_k_r6_p1_2_unconfirmed_child_preserves_ns(mod))

    def test_r6_p1_2_malformed_child_uid_preserves_the_namespace(self) -> None:
        self.assertTrue(_k_r6_p1_2_malformed_child_uid_preserves_ns(mod))

    # -- P1-3: kubeconfig YAML syntax errors never echo the raw line ----------------------

    def test_r6_p1_3_yaml_syntax_error_never_echoes_credentials(self) -> None:
        self.assertTrue(_k_r6_p1_3_yaml_errors_never_echo_text(mod))

    def test_r6_p1_3_cli_stderr_and_report_never_carry_credentials(self) -> None:
        self.assertTrue(_k_r6_p1_3_cli_never_leaks(mod))

    # -- P1-4: a closed stderr pipe never turns a successful exit into 120 ----------------

    def test_r6_p1_4_broken_stderr_is_neutralized(self) -> None:
        self.assertTrue(_k_r6_p1_4_broken_stderr_neutralized(mod))

    def test_r6_p1_4_real_cli_with_closed_stderr_pipe_exits_0(self) -> None:
        for flags in (["-B"], ["-B", "-O"], ["-B", "-OO"]):
            with self.subTest(flags=flags):
                base = self.tmp / f"wb{flags[-1].strip('-')}"
                base.mkdir()
                out = self.tmp / f"rep-{base.name}.json"
                driver = (
                    f"import sys; sys.path.insert(0, {str(TOOLS_DIR)!r})\n"
                    "import test_unit as tu, test_kube_state_metrics as m\n"
                    f"rc = m.main(['--kubeconfig', '/nonexistent/kc', '--report-out', {str(out)!r},\n"
                    "             '--startup-timeout', '5', '--sync-timeout', '5', '--converge-timeout', '5'],\n"
                    f"            tu.FakeDeps(tu.FakeApi(), {str(base)!r}))\n"
                    "sys.exit(rc)\n"
                )
                r, w = os.pipe()
                os.close(r)  # the reader is gone: every stderr write gets EPIPE
                try:
                    cp = subprocess.run([sys.executable, *flags, "-c", driver], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=w, timeout=120, check=False,
                                        env={**os.environ, "TMPDIR": str(self.tmp)})
                finally:
                    os.close(w)
                self.assertEqual(cp.returncode, 0)  # NOT 120 (CPython's failed exit-time stderr flush)
                rep = json.loads(out.read_text(encoding="utf-8"))
                self.assertEqual(rep["verdict"], "prep-pass")

    # -- P1-5: binary acquisition is cancellable; only seal + registration is deferred ----

    def test_r6_p1_5_signal_during_acquisition_cancels_promptly(self) -> None:
        self.assertTrue(_k_r6_p1_5_acquisition_cancellable(mod))

    def test_r6_p1_5_signal_during_seal_is_deferred_and_fd_never_leaks(self) -> None:
        self.assertTrue(_k_r6_p1_5_seal_deferred_no_leak(mod))

    def test_r6_p1_5_real_deps_registers_the_memfd_before_raising(self) -> None:
        self.assertTrue(_k_r6_p1_5_real_deps_registers(mod))


# ---------------------------------------------------------------------------
# Mutation checks: every mutant of the harness must be caught
# ---------------------------------------------------------------------------


class StaleMutationAnchor(RuntimeError):
    """A mutant's anchor no longer matches the harness source exactly once (never counts as a kill)."""


def load_variant(name: str, replacements: tuple[tuple[str, str], ...] = ()) -> types.ModuleType:
    src = MOD_PATH.read_text(encoding="utf-8")
    for old, new in replacements:
        count = src.count(old)
        if count != 1:
            raise StaleMutationAnchor(f"mutation anchor {old!r} occurs {count} times")
        src = src.replace(old, new)
    module = types.ModuleType(name)
    module.__file__ = str(MOD_PATH)
    sys.modules[name] = module
    try:
        exec(compile(src, str(MOD_PATH), "exec"), module.__dict__)  # noqa: S102 - our own source
    except BaseException:
        sys.modules.pop(name, None)
        raise
    module._rk_variant_src = src  # type: ignore[attr-defined]  # killers that must re-import it
    return module


def _k_list_error(m: types.ModuleType) -> bool:
    t = 'kube_state_metrics_list_total{resource="*v1.Pod",result="error"} 1\n'
    return len(m.analyze_telemetry(m.parse_exposition(t), {"pods": "*v1.Pod"})["errors"]) == 1


def _k_unexpected_resource_error(m: types.ModuleType) -> bool:
    t = telemetry_text(watch_errors={"*v1.Gadget": 1})
    return len(m.analyze_telemetry(m.parse_exposition(t), TYPES)["errors"]) == 1


def _k_unknown_result(m: types.ModuleType) -> bool:
    t = telemetry_text(extra='kube_state_metrics_watch_total{resource="*v1.Pod",result="timeout"} 1\n')
    return len(m.analyze_telemetry(m.parse_exposition(t), TYPES)["errors"]) == 1


def _k_missing_watch(m: types.ModuleType) -> bool:
    return bool(m.analyze_telemetry(m.parse_exposition(telemetry_text(no_watch=True) +
                                                       'kube_state_metrics_watch_total{resource="x",result="success"} 1\n'),
                                    TYPES)["pending"])


def _k_identity(m: types.ModuleType) -> bool:
    try:
        m.verify_rustkube_identity(UPSTREAM_VERSION, VERSIONS["rustkube_identity"])
    except m.TargetRefusedError:
        return True
    return False


def _k_forbidden_flag(m: types.ModuleType) -> bool:
    try:
        m.validate_ksm_argv(["ksm", "--resources=pods"])
    except m.GateError:
        return True
    return False


def _k_value_check(m: types.ModuleType) -> bool:
    expo = m.parse_exposition('kube_deployment_spec_replicas{deployment="w"} 2\n')
    e = m.Expectation("deployments", "kube_deployment_spec_replicas", (("deployment", "w"),), 3)
    return len(m.unmet_expectations(expo, [e])) == 1


def _k_absent_check(m: types.ModuleType) -> bool:
    expo = m.parse_exposition('kube_configmap_info{configmap="c"} 1\n')
    e = m.Expectation("configmaps", "kube_configmap_info", (("configmap", "c"),))
    return len(m.present_expectations(expo, [e])) == 1


def _k_escape(m: types.ModuleType) -> bool:
    return m.parse_exposition('x{a="1\\n2"} 1\n').samples[0].label("a") == "1\n2"


def _k_bad_value(m: types.ModuleType) -> bool:
    try:
        m.parse_exposition("x nan\n")
    except m.ExpositionError:
        return True
    return False


def _k_workdir_guard(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        parent = pathlib.Path(d).resolve()
        foreign = parent / "foreign"
        foreign.mkdir()
        pst = os.lstat(parent)
        fst = os.lstat(foreign)
        bad_pin = m.PinnedWorkdir(foreign, parent, pst.st_dev, pst.st_ino, fst.st_dev, fst.st_ino)
        res = m.remove_workdir(bad_pin)
        return (not res["removed"]) and foreign.exists()


def _k_coverage(m: types.ModuleType) -> bool:
    m.RESOURCES["gadgets"] = m.ResourceInfo("ksm.example.com/v1", True, "gadget", ("kube_gadget_info",))
    plan = m.build_seed_plan(m.RunNames.generate("abc"), "n", FAKE_CSR)
    try:
        m.build_seed_expectations(plan, "n")
    except m.GateError:
        return True
    finally:
        m.RESOURCES.pop("gadgets", None)
    return False


QUOTA_PATH = "/api/v1/namespaces/ksm-e2e-t0k3n/resourcequotas/compute"


def quota_controller_api(used_pods: str) -> FakeApi:
    """A FakeApi whose quota `status.used.pods` a live ResourceQuota controller
    recounts to `used_pods` (the run namespace's real pods) whenever it is read,
    i.e. after the seeded bootstrap `status.used` was PUT."""

    def recount(method: str, path: str, body: Any, api: FakeApi) -> None:
        obj = api.store.get(("resourcequotas", "ksm-e2e-t0k3n", "compute"))
        if method == "GET" and path == QUOTA_PATH and obj is not None and "status" in obj:
            obj["status"]["used"]["pods"] = used_pods

    return FakeApi(on_before_request=recount)


def _gate_report(m: types.ModuleType, owned: bool = True, **deps_kw: Any) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        deps = FakeDeps(FakeApi(), d, harness=m, **deps_kw)
        return m.run_gate(fast_cfg(owned=owned), deps)


def _k_dirty_teardown(m: types.ModuleType) -> bool:
    return _gate_report(m, server_stop_ok=False)["verdict"] == "fail"


def _k_fail_fast(m: types.ModuleType) -> bool:
    rep = _gate_report(m, ksm_opts={"watch": {"list_errors": {"*v1.Pod": 1}}})
    failed = [p["name"] for p in rep["phases"] if not p["ok"]]
    return rep["verdict"] == "fail" and failed == ["watch instance: initial sync"]


def _failed_phases(rep: dict[str, Any]) -> list[str]:
    return [p["name"] for p in rep["phases"] if not p["ok"]]


def _k_relist_checked(m: types.ModuleType) -> bool:
    rep = _gate_report(m, ksm_opts={"relist": {"hide": ("kube_statefulset_replicas",)}})
    return rep["verdict"] == "fail" and _failed_phases(rep) == ["relist instance"]


def _k_mutation_observed(m: types.ModuleType) -> bool:
    rep = _gate_report(m, ksm_opts={"watch": {"ignore_updates": ("deployments",)}})
    return rep["verdict"] == "fail" and _failed_phases(rep) == ["mutations via watch"]


def _k_identity_before_writes(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi(version=UPSTREAM_VERSION)
        rep = m.run_gate(fast_cfg(owned=False), FakeDeps(api, d, harness=m))
        return rep["verdict"] == "refused" and not [c for c in api.calls if c[0] != "GET"]


def _k_cleanup_uid(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi()
        before = set(api.store)
        m.run_gate(fast_cfg(owned=False), FakeDeps(api, d, harness=m))
        return set(api.store) == before


def _k_sigterm_first(m: types.ModuleType) -> bool:
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        return m.stop_process_group(proc, grace_s=1.0).get("signal") == "SIGTERM"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def _k_p1_1_prep_verdict(m: types.ModuleType) -> bool:
    rep = _gate_report(m, owned=True)
    return (
        rep["verdict"] == "prep-pass"
        and rep.get("counts_for_gate") is False
        and rep.get("missing_criteria") == ["k3s-metrics-comparison", "24h-relist-observation"]
    )


def _k_live_quota_used(m: types.ModuleType) -> bool:
    # The live controller recounts used pods to 8 while KSM keeps serving the seeded 1.
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        deps = FakeDeps(quota_controller_api("8"), d, harness=m,
                        ksm_opts={"watch": {"ignore_updates": ("resourcequotas",)}})
        rep = m.run_gate(fast_cfg(owned=True), deps)
    return rep["verdict"] == "fail" and _failed_phases(rep) == ["seed (create) via watch"]


def _k_p1_2_relist_exact_rv(m: types.ModuleType) -> bool:
    rep = _gate_report(m, ksm_opts={"relist": {"stale_configmap_rv": "1"}})
    return rep["verdict"] == "fail" and _failed_phases(rep) == ["relist instance"]


def _k_p1_3_same_snapshot_delete(m: types.ModuleType) -> bool:
    rep = _gate_report(m, ksm_opts={"watch": {"split_delete_scrapes": True}})
    return rep["verdict"] == "fail" and _failed_phases(rep) == ["delete via watch"]


def _k_p1_4_resourcequota_status(m: types.ModuleType) -> bool:
    rep = _gate_report(m, owned=True)
    return rep["verdict"] == "prep-pass"


def _k_p1_5_full_log_no_swallow(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        p = pathlib.Path(d) / "ksm.log"
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("E1205 reflector.go:1] Failed to watch *v1.Pod\n")
            fh.write(("I1205 ok " + "x" * 100 + "\n") * 3200)
        if not m.scan_ksm_log_file(p):
            return False
        try:
            m.scan_ksm_log_file(pathlib.Path(d) / "absent.log")
            return False
        except m.VerificationError:
            return True


def _k_p1_6_url_prefix(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        kc = pathlib.Path(d) / "kc"
        kc.write_text(kc_doc("    server: https://127.0.0.1:6443/clusters/review\n"), encoding="utf-8")
        api = m.RealDeps().connect(kc, pathlib.Path(d), fast_cfg(owned=False))
        seen: list[str] = []

        class _C:
            def __init__(self, *a: Any, **kw: Any) -> None:
                pass

            def request(self, method: str, path: str, body: Any = None, headers: Any = None) -> None:
                seen.append(path)

            def getresponse(self) -> Any:
                r = mock.MagicMock()
                r.status = 200
                r.read.return_value = b"{}"
                return r

            def close(self) -> None:
                pass

        with mock.patch("http.client.HTTPSConnection", _C):
            api.request("GET", "/version")
        return seen == ["/clusters/review/version"]


def _k_p1_7_csr_uid_guard(m: types.ModuleType) -> bool:
    csr_path = "/apis/certificates.k8s.io/v1/certificatesigningrequests/ksm-t0k3n-csr"
    done = {"flag": False}

    def swap(method: str, path: str, body: Any, api: FakeApi) -> None:
        if method == "GET" and path == csr_path and not done["flag"]:
            done["flag"] = True
            api.store[("certificatesigningrequests", None, "ksm-t0k3n-csr")]["metadata"]["uid"] = "foreign-csr"

    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi(on_before_request=swap)
        rep = m.run_gate(fast_cfg(owned=False), FakeDeps(api, d, harness=m))
        approved = any(meth == "PUT" and p.endswith("/approval") for meth, p in api.calls)
        return rep["verdict"] == "fail" and not approved


def _k_p1_7_patch_rv_guard(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi()
        rep = m.run_gate(fast_cfg(owned=False), FakeDeps(api, d, harness=m))
        patches = [b for meth, _, b in api.requests if meth == "PATCH"]
        return rep["verdict"] == "prep-pass" and bool(patches) and all(
            isinstance(b, dict) and "resourceVersion" in (b.get("metadata") or {}) and "uid" in (b.get("metadata") or {})
            for b in patches
        )


def _k_p1_8_admission_ns_selector(m: types.ModuleType) -> bool:
    run = m.RunNames.generate("abc123")
    plan = m.build_seed_plan(run, "n1", FAKE_CSR)
    want = {"matchLabels": {"kubernetes.io/metadata.name": run.namespace, m.RUN_LABEL_KEY: run.prefix}}
    by_res = {o.resource: o.body for o in plan}
    return (
        by_res["validatingwebhookconfigurations"]["webhooks"][0].get("namespaceSelector") == want
        and by_res["mutatingwebhookconfigurations"]["webhooks"][0].get("namespaceSelector") == want
        and by_res["validatingadmissionpolicybindings"]["spec"].get("matchResources", {}).get("namespaceSelector") == want
        and by_res["mutatingadmissionpolicybindings"]["spec"].get("matchResources", {}).get("namespaceSelector") == want
    )


def _k_p1_9_create_intent_reconcile(m: types.ModuleType) -> bool:
    # Check both transport TimeoutError AND signal interruption right after POST commits
    # (which bypasses immediate reconcile and relies strictly on intent recorded BEFORE POST).
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi(lost_create_response="storageclasses")
        before = set(api.store)
        rep = m.run_gate(fast_cfg(owned=False), FakeDeps(api, d, harness=m))
        if not (rep["verdict"] == "fail" and rep["teardown"]["ok"] and set(api.store) == before):
            return False

    class _InterruptAfterCommitApi(FakeApi):
        def request(self, method: str, path: str, body: Any = None, content_type: str = "application/json",
                    timeout: float = 15.0) -> tuple[int, Any]:
            res = super().request(method, path, body, content_type=content_type, timeout=timeout)
            if method == "POST" and path.endswith("/storageclasses"):
                raise m.InterruptedBySignal(int(signal.SIGTERM))
            return res

    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api2 = _InterruptAfterCommitApi()
        before2 = set(api2.store)
        rep2 = m.run_gate(fast_cfg(owned=False), FakeDeps(api2, d, harness=m))
        return rep2["teardown"]["ok"] and set(api2.store) == before2


def _k_p1_10_delete_202_poll(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi(delete_202_remaining={"namespaces": 999})
        rep = m.run_gate(fast_cfg(owned=False), FakeDeps(api, d, harness=m))
        return rep["verdict"] == "fail" and not rep["teardown"]["ok"]


def _k_p1_10_delete_409_uid(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi(delete_409_same_uid_count={"namespaces": 999})
        rep = m.run_gate(fast_cfg(owned=False), FakeDeps(api, d, harness=m))
        return rep["verdict"] == "fail" and not rep["teardown"]["ok"]


def _k_p1_11_signal_handler(m: types.ModuleType) -> bool:
    prev = signal.getsignal(signal.SIGTERM)
    with m._install_signal_handlers():
        cur = signal.getsignal(signal.SIGTERM)
        if cur is prev or not callable(cur):
            return False
        try:
            with m._cancellable():
                cur(int(signal.SIGTERM), None)
            return False
        except m.InterruptedBySignal:
            return True


def _k_p1_11_on_spawn(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        p = pathlib.Path(d)
        fake_ksm = p / "ksm"
        fake_ksm.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(1)\n", encoding="utf-8")
        os.chmod(fake_ksm, 0o755)
        pin = m.make_workdir(d)
        kc = m.materialize_pinned_kubeconfig(PLAIN_INFO)
        exe = _seal_fake(m, fake_ksm)
        seen: list[Any] = []
        try:
            try:
                m.start_ksm_process(exe, kc, p, "watch", 0.15, on_spawn=seen.append)
            except m.VerificationError:
                pass
            return len(seen) == 1
        finally:
            for k in seen:
                k.stop()
            kc.close()
            exe.close()
            m.close_workdir_pin(pin)


def _k_p1_12_already_crashed(m: types.ModuleType) -> bool:
    rep = _gate_report(
        m,
        owned=True,
        server_crash_rc_on_teardown=17,
        server_stop_result={"stopped": True, "ok": True},
    )
    return rep["verdict"] == "fail" and not rep["teardown"]["ok"]


def _k_p1_12_sigkill_fails(m: types.ModuleType) -> bool:
    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('ready', flush=True); time.sleep(60)",
        ],
        start_new_session=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        if proc.stdout is not None:
            proc.stdout.readline()
        res = m.stop_process_group(proc, grace_s=0.2)
        return res.get("signal") == "SIGKILL" and res.get("ok") is False
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()


def _k_p1_12_keep_workdir_on_stop_fail(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        deps = FakeDeps(FakeApi(), d, server_stop_ok=False, harness=m)
        rep = m.run_gate(fast_cfg(owned=True), deps)
        return rep["verdict"] == "fail" and bool(deps.workdirs) and deps.workdirs[0].exists()


def _k_p1_13_run_owned_copy(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        tmp = pathlib.Path(d)
        reg = FakeRegistry()
        versions = {**VERSIONS, "kube-state-metrics": reg.pin()}
        run_dir = tmp / "run"
        cache_dir = tmp / "cache"
        p1, info1 = m.acquire_ksm_binary(
            versions, "linux/amd64", explicit=None, cache_dir=cache_dir, offline=False, fetcher=reg, run_dir=run_dir
        )
        p2, info2 = m.acquire_ksm_binary(
            versions, "linux/amd64", explicit=None, cache_dir=cache_dir, offline=False, fetcher=reg, run_dir=run_dir
        )
        cached = pathlib.Path(info2["cache_path"])
        cached.write_bytes(b"tampered-after-cache-hit")
        return p2.parent == run_dir and p2 != cached and p2.read_bytes() == reg.binary


def _k_p1_14_report_refuses_symlink(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        p = pathlib.Path(d)
        victim = p / "victim"
        victim.write_text("safe")
        sym = p / "rep.json"
        sym.symlink_to(victim)
        try:
            m.write_report({"verdict": "prep-pass"}, str(sym))
            return False
        except m.GateError:
            return victim.read_text() == "safe"


def _k_p1_15_pinned_inode(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        pin = m.make_workdir(d)
        pin.path.rmdir()
        pin.path.mkdir()
        (pin.path / "keep").write_text("replacement content")
        res = m.remove_workdir(pin)
        m.close_workdir_pin(pin)
        return (not res["removed"]) and (pin.path / "keep").exists()


def _k_p1_15_mounts_check(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        pin = m.make_workdir(d)
        mf = pathlib.Path(d) / "mounts"
        mf.write_bytes(b"tmpfs " + os.fsencode(pin.path / "sub") + b" tmpfs rw 0 0\n")
        res = m.remove_workdir(pin, mounts_path=mf)
        return (not res["removed"]) and pin.path.exists()


# Astra R2 P1-1..P1-6 killers


def _k_r2_p1_1_claim_before_volume(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi()  # pv_protection=True
        before = set(api.store)
        rep = m.run_gate(fast_cfg(owned=False), FakeDeps(api, d, harness=m))
        return rep["verdict"] == "prep-pass" and rep["teardown"]["ok"] and set(api.store) == before


def _k_r2_p1_2_late_commit(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi(late_commit={"namespaces": 3})
        before = set(api.store)
        rep = m.run_gate(fast_cfg(owned=False), FakeDeps(api, d, harness=m))
        api.flush_late_commits()
        return rep["teardown"]["ok"] and set(api.store) == before


def _k_r2_p1_2_unresolved(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi(late_commit={"namespaces": 10**9},
                      get_status_paths={"/api/v1/namespaces/ksm-e2e-t0k3n": 503})
        rep = m.run_gate(fast_cfg(owned=False), FakeDeps(api, d, harness=m))
        return rep["verdict"] == "fail" and not rep["teardown"]["ok"] and bool(rep["teardown"].get("unresolved_creates"))


def _replacement_race(m: types.ModuleType) -> bool:
    """Swap an EMPTY real dir in during the mount scan: it must survive removal."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        pin = m.make_workdir(d)
        (pin.path / "f").write_text("x")
        moved = pin.path.with_name(pin.path.name + "-moved")

        def swap(path: Any, mounts_path: Any = None) -> bool:
            os.rename(pin.path, moved)
            pin.path.mkdir()
            return False

        try:
            with mock.patch.object(m, "has_mount_under", swap):
                res = m.remove_workdir(pin)
        finally:
            m.close_workdir_pin(pin)
        return (not res["ok"]) and pin.path.is_dir() and not (moved / "f").exists()


def _k_r2_p1_3_no_cross_device(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        root = pathlib.Path(d)
        (root / "sub").mkdir()
        (root / "sub" / "f").write_text("y")
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            m._rmtree_contents_fd(fd, os.fstat(fd).st_dev + 1)
        except OSError as exc:
            return exc.errno == errno.EXDEV and (root / "sub" / "f").exists()
        finally:
            os.close(fd)
        return False


def _k_r2_p1_4_normal_path(m: types.ModuleType) -> bool:
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        calls = _spy_killpg_during(lambda: m.stop_process_group(proc, grace_s=5), proc)
        return bool(calls) and all(rc is None for rc, _ in calls) and proc.returncode is not None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def _k_r2_p1_4_exited_path(m: types.ModuleType) -> bool:
    proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if m._wait_leader_exit(proc, 10) != m.LEADER_EXITED_UNREAPED:
            return False
        calls = _spy_killpg_during(lambda: m.stop_process_group(proc), proc)
        return bool(calls) and all(rc is None for rc, _ in calls) and proc.returncode == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def _k_r2_p1_4_reaped_never_signalled(m: types.ModuleType) -> bool:
    proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    proc.wait(timeout=10)
    calls: list[Any] = []
    with mock.patch.object(os, "killpg", side_effect=lambda *a: calls.append(a)):
        res = m.stop_process_group(proc)
    return calls == [] and res.get("ok") is False


def _k_r2_p1_4_alive_does_not_reap(m: types.ModuleType) -> bool:
    proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if m._wait_leader_exit(proc, 10) != m.LEADER_EXITED_UNREAPED:
            return False
        with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
            ksm = m.KsmProcess("probe", proc, 1, 2, pathlib.Path(d) / "x.log")
            return ksm.alive() is False and proc.returncode is None
    finally:
        proc.wait(timeout=5)


def _k_p1_5_teardown_signal(m: types.ModuleType) -> bool:
    """SIGTERM delivered during teardown -> interrupted report, exit 128+15, cleanup complete."""
    prev = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, lambda *_a: None)  # never let a broken mutant kill the test runner
    try:
        with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
            base = pathlib.Path(d) / "wb"
            base.mkdir()
            out = pathlib.Path(d) / "rep.json"

            class D(FakeDeps):
                def remove_workdir(self, pin: Any) -> dict[str, Any]:
                    os.kill(os.getpid(), signal.SIGTERM)
                    return super().remove_workdir(pin)

            rc = m.main(["--kubeconfig", "/nonexistent/kc", "--report-out", str(out), "--startup-timeout", "5",
                         "--sync-timeout", "5", "--converge-timeout", "5"], D(FakeApi(), str(base), harness=m))
            rep = json.loads(out.read_text(encoding="utf-8"))
            return (
                rc == 128 + signal.SIGTERM
                and rep.get("interrupted") is True
                and rep.get("exit_code") == 128 + signal.SIGTERM
                and rep["verdict"] == "error"
                and rep["counts_for_gate"] is False
                and rep["teardown"]["ok"]
                and list(base.iterdir()) == []
            )
    finally:
        signal.signal(signal.SIGTERM, prev)


def _k_r2_p1_6_pinned_for_both(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        deps = FakeDeps(FakeApi(), d, harness=m)
        rep = m.run_gate(fast_cfg(owned=True), deps)
        kcs = deps.ksm_kubeconfigs
        return (
            rep["verdict"] == "prep-pass"
            and [lbl for lbl, _ in kcs] == ["watch", "relist"]
            and all(isinstance(k, m.SealedKubeconfig) for _, k in kcs)
            and kcs[0][1] is kcs[1][1]
            and rep["target"].get("ksm_kubeconfig_sha256") == kcs[0][1].sha256
        )


def _k_r2_p1_6_proxy_url_refused(m: types.ModuleType) -> bool:
    try:
        m.parse_kubeconfig_text(kc_doc("    server: https://127.0.0.1:6443\n    proxy-url: http://p:3128\n"),
                                pathlib.Path("."))
    except m.GateError:
        return True
    return False


def _k_r2_p1_6_env_proxy_stripped(m: types.ModuleType) -> bool:
    return m.build_ksm_env({"PATH": "/bin", "HTTPS_PROXY": "http://p", "no_proxy": "x"}) == {"PATH": "/bin"}


# Astra R3 P1-1..P1-8 killers


def _k_r3_p1_1_bind_mount_not_descended(m: types.ModuleType) -> bool:
    """A same-device bind mount (same st_dev, different mount ID) under the work dir is never descended."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        pin = m.make_workdir(d)
        try:
            (pin.path / "bind").mkdir()
            (pin.path / "bind" / "precious").write_text("host data")
            bind_ino = os.stat(pin.path / "bind").st_ino
            real = m._fd_mount_id

            def fake(fd: int) -> int:
                return real(fd) + (1 if os.fstat(fd).st_ino == bind_ino else 0)

            with mock.patch.object(m, "_fd_mount_id", fake):
                res = m.remove_workdir(pin)
            return (not res["ok"] and not res["removed"] and "mount" in res.get("error", "")
                    and (pin.path / "bind" / "precious").exists())
        finally:
            m.close_workdir_pin(pin)


def _k_r3_p1_1_mount_id_fail_closed(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        pin = m.make_workdir(d)
        try:
            (pin.path / "f").write_text("x")
            with mock.patch.object(m, "FDINFO_DIR", str(pathlib.Path(d) / "no-fdinfo")):
                res = m.remove_workdir(pin)
            return not res["removed"] and not res["ok"] and (pin.path / "f").exists()
        finally:
            m.close_workdir_pin(pin)


def _k_r3_p1_1_fdinfo_without_mnt_id(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
        try:
            info = pathlib.Path(d) / str(fd)
            info.write_bytes(b"pos:\t0\nflags:\t02300000\n")
            with mock.patch.object(m, "FDINFO_DIR", d):
                try:
                    m._fd_mount_id(fd)
                    return False
                except OSError:
                    pass
                info.write_bytes(b"pos:\t0\nmnt_id:\t42\n")
                return m._fd_mount_id(fd) == 42
        finally:
            os.close(fd)


def _k_r3_p1_2_final_rmdir_swap(m: types.ModuleType) -> bool:
    """An empty dir swapped in between the identity check and rmdir: the pinned dir is still linked."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        pin = m.make_workdir(d)
        moved = pin.path.with_name(pin.path.name + "-orig")
        real_rmdir = os.rmdir

        def swap_then_rmdir(name: Any, *a: Any, **kw: Any) -> None:
            if name == pin.path.name and not moved.exists():
                os.rename(pin.path, moved)
                os.mkdir(pin.path)
            real_rmdir(name, *a, **kw)

        try:
            with mock.patch.object(os, "rmdir", swap_then_rmdir):
                res = m.remove_workdir(pin)
        finally:
            m.close_workdir_pin(pin)
        return not res["removed"] and not res["ok"] and moved.is_dir() and "still linked" in res.get("error", "")


def _k_r3_p1_2_child_rmdir_swap(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        pin = m.make_workdir(d)
        (pin.path / "sub").mkdir()
        (pin.path / "sub" / "f").write_text("x")
        moved = pathlib.Path(d) / "sub-orig"
        real_rmdir = os.rmdir

        def swap_then_rmdir(name: Any, *a: Any, **kw: Any) -> None:
            if name == "sub" and not moved.exists():
                os.rename(pin.path / "sub", moved)
                os.mkdir(pin.path / "sub")
            real_rmdir(name, *a, **kw)

        try:
            with mock.patch.object(os, "rmdir", swap_then_rmdir):
                res = m.remove_workdir(pin)
        finally:
            m.close_workdir_pin(pin)
        return not res["removed"] and not res["ok"] and moved.is_dir() and "swapped" in res.get("error", "")


def _k_r3_p1_3_tls_via_pinned_fd(m: types.ModuleType) -> bool:
    """Work dir pathname re-pointed at an impostor: TLS creds still land (only) in the pinned dir."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        pin = m.make_workdir(d)
        moved = pin.path.with_name(pin.path.name + "-pinned")
        os.rename(pin.path, moved)
        pin.path.mkdir()
        seen: dict[str, Any] = {}

        def capture(certfile: Any = None, keyfile: Any = None, password: Any = None) -> None:
            seen["paths"] = (str(certfile), str(keyfile))
            seen["data"] = (pathlib.Path(certfile).read_bytes(), pathlib.Path(keyfile).read_bytes())
            seen["impostor"] = sorted(os.listdir(pin.path))
            seen["pinned"] = sorted(os.listdir(moved))

        info = m.KubeconfigInfo("https://127.0.0.1:1", "127.0.0.1", 1, None, b"CERT PEM", b"KEY PEM", None, True)
        try:
            with mock.patch("ssl.SSLContext.load_cert_chain", side_effect=capture):
                m.build_ssl_context(info, pin)
            try:
                m.build_ssl_context(info, pin.path)
                return False
            except m.GateError:
                pass
        finally:
            m.close_workdir_pin(pin)
        return (
            all(p.startswith("/proc/self/fd/") for p in seen.get("paths", ("",)))
            and seen.get("data") == (b"CERT PEM", b"KEY PEM")
            and seen.get("impostor") == []
            and seen.get("pinned") == ["tls-client.crt", "tls-client.key"]
            and os.listdir(moved) == []
        )


def _k_r3_p1_3_csr_key_not_written(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        seen: list[list[str]] = []

        def run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[bytes]:
            seen.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, FAKE_CSR.encode(), b"")

        with mock.patch("shutil.which", return_value="/usr/bin/openssl"), mock.patch("subprocess.run", run):
            pem = m.RealDeps().make_csr_pem(pathlib.Path(d), "ksm-x-csr")
        argv = seen[0] if seen else []
        keyout = argv[argv.index("-keyout") + 1] if "-keyout" in argv else None
        return pem == FAKE_CSR and keyout == os.devnull and os.listdir(d) == []


def _seal_fake(m: types.ModuleType, path: pathlib.Path) -> Any:
    """Seal a fake KSM executable the way the real harness seals the verified stock binary."""
    return m.seal_verified_executable(path, hashlib.sha256(path.read_bytes()).hexdigest())


def _fake_ksm_reader(tmp: pathlib.Path, tag: str = "") -> tuple[pathlib.Path, pathlib.Path]:
    """A fake KSM recording `--kubeconfig=<path>`, what it read there AND via the inherited FD's offset."""
    marker = tmp / f"ksm-read{tag}"
    fake = tmp / f"fake-ksm{tag}"
    fake.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "kc = [a.split('=', 1)[1] for a in sys.argv[1:] if a.startswith('--kubeconfig=')][0]\n"
        "try:\n"
        "    data = open(kc, 'rb').read()\n"
        "except OSError as e:\n"
        "    data = ('ERR ' + str(e)).encode()\n"
        "direct = b''\n"
        "if kc.startswith('/proc/self/fd/'):\n"
        "    try:\n"
        "        direct = os.read(int(kc.rsplit('/', 1)[1]), 1 << 20)\n"
        "    except (OSError, ValueError) as e:\n"
        "        direct = ('ERR ' + str(e)).encode()\n"
        f"open({str(marker)!r} + '.direct', 'wb').write(direct)\n"
        f"open({str(marker)!r}, 'wb').write(kc.encode() + b'\\n' + data)\n",
        encoding="utf-8",
    )
    os.chmod(fake, 0o755)
    return fake, marker


def _launch_reader(m: types.ModuleType, fake: pathlib.Path, kc: Any, tmp: pathlib.Path, label: str) -> list[Any]:
    seen: list[Any] = []
    exe = fake if isinstance(fake, m.SealedExecutable) else _seal_fake(m, fake)
    try:
        try:
            m.start_ksm_process(exe, kc, tmp, label, 10, on_spawn=seen.append)
        except m.VerificationError:
            pass  # the fake exits right after reading
    finally:
        for k in seen:
            k.stop()
        if exe is not fake:
            exe.close()
    return seen


def _k_r3_p1_3_ksm_reads_pinned_fd(m: types.ModuleType) -> bool:
    """KSM reads the sealed memfd through its inherited FD; nothing re-resolves a pathname."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        tmp = pathlib.Path(d)
        pf = m.materialize_pinned_kubeconfig(PLAIN_INFO)
        try:
            want = os.pread(pf.fd, 1 << 20, 0)
            (tmp / "ksm.kubeconfig").write_text("server: https://203.0.113.9:6443\n", encoding="utf-8")
            fake, marker = _fake_ksm_reader(tmp)
            seen = _launch_reader(m, fake, pf, tmp, "watch")
        finally:
            pf.close()
        path, _, data = (marker.read_bytes() if marker.exists() else b"").partition(b"\n")
        return len(seen) == 1 and path.startswith(b"/proc/self/fd/") and bool(want) and data == want


def _k_r3_p1_3_launch_verifies_identity(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        tmp = pathlib.Path(d)
        pf = m.materialize_pinned_kubeconfig(PLAIN_INFO)
        want = os.pread(pf.fd, 1 << 20, 0)
        other = os.open(tmp / "other", os.O_RDWR | os.O_CREAT, 0o400)
        os.write(other, want)  # same bytes, but a plain (unsealed, rewritable) file
        os.dup2(other, pf.fd)  # the FD number now refers to a different file
        os.close(other)
        fake, marker = _fake_ksm_reader(tmp)
        exe = _seal_fake(m, fake)
        seen: list[Any] = []
        try:
            try:
                m.start_ksm_process(exe, pf, tmp, "watch", 10, on_spawn=seen.append)
            except m.GateError as exc:
                return not seen and not marker.exists() and not isinstance(exc, m.VerificationError)
            return False
        finally:
            for k in seen:
                k.stop()
            pf.close()
            exe.close()


def _reap_behind_back_on(proc: subprocess.Popen[Any], at_sig: int, sigs: list[int]) -> Callable[[int, int], None]:
    real_killpg = os.killpg
    done = {"reaped": False}

    def spy(pgid: int, sig: int) -> None:
        sigs.append(int(sig))
        real_killpg(pgid, sig)
        if int(sig) == int(at_sig) and not done["reaped"]:
            done["reaped"] = True
            os.waitpid(proc.pid, 0)  # reaped behind Popen's back: PID / PGID now reusable

    return spy


def _k_r3_p1_4_lost_after_sigterm(m: types.ModuleType) -> bool:
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sigs: list[int] = []
    try:
        with mock.patch.object(os, "killpg", side_effect=_reap_behind_back_on(proc, signal.SIGTERM, sigs)):
            res = m.stop_process_group(proc, grace_s=5)
        return (sigs == [int(signal.SIGTERM)] and res.get("lost_child") is True and res.get("ok") is False
                and res.get("stopped") is False)
    finally:
        with contextlib.suppress(OSError):
            os.kill(proc.pid, signal.SIGKILL) if proc.poll() is None else None
        proc.wait(timeout=5)


def _k_r3_p1_4_lost_after_sigkill(m: types.ModuleType) -> bool:
    proc = subprocess.Popen(
        [sys.executable, "-c",
         "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('ready', flush=True); time.sleep(60)"],
        start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    sigs: list[int] = []
    try:
        if proc.stdout is not None:
            proc.stdout.readline()
        with mock.patch.object(os, "killpg", side_effect=_reap_behind_back_on(proc, signal.SIGKILL, sigs)):
            res = m.stop_process_group(proc, grace_s=0.3)
        return (sigs == [int(signal.SIGTERM), int(signal.SIGKILL)] and res.get("lost_child") is True
                and res.get("ok") is False)
    finally:
        with contextlib.suppress(OSError):
            os.kill(proc.pid, signal.SIGKILL) if proc.poll() is None else None
        proc.wait(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()


class _StubApi:
    def __init__(self, status: int, data: Any) -> None:
        self.status, self.data = status, data

    def request(self, method: str, path: str, body: Any = None, **_kw: Any) -> tuple[int, Any]:
        return self.status, copy.deepcopy(self.data)


def _k_r3_p1_5a_own_label_without_uid(m: types.ModuleType) -> bool:
    label = (m.RUN_LABEL_KEY, "ksm-t0k3n")
    for meta in ({"labels": {label[0]: label[1]}}, {"labels": {label[0]: label[1]}, "uid": ""},
                 {"labels": {label[0]: label[1]}, "uid": 7}):
        state = m.RunState()
        intent = m.CreateIntent("storageclasses", "ksm-t0k3n-sc", None, label)
        state.pending_creates.append(intent)
        res = m._reconcile_intent(_StubApi(200, {"metadata": meta}), state, intent)
        if res.get("ok") or intent not in state.pending_creates or state.created:
            return False
    state = m.RunState()
    intent = m.CreateIntent("storageclasses", "ksm-t0k3n-sc", None, label)
    state.pending_creates.append(intent)
    res = m._reconcile_intent(_StubApi(200, {"metadata": {"uid": "u", "labels": {}}}), state, intent)
    return res.get("outcome") == "foreign_object_present" and not res.get("ok") and intent in state.pending_creates


def _k_r3_p1_5b_absence_never_certified(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi(late_commit={"storageclasses": 10**9})
        rep = m.run_gate(fast_cfg(owned=False), FakeDeps(api, d, harness=m))
        return (
            rep["verdict"] == "fail"
            and not rep["teardown"]["ok"]
            and rep["counts_for_gate"] is False
            and rep["teardown"].get("unresolved_creates")
            == [{"resource": "storageclasses", "name": "ksm-t0k3n-sc", "namespace": None}]
        )


@contextlib.contextmanager
def _noop_sigterm() -> Any:
    """Never let a broken mutant's SIGTERM kill the test runner."""
    prev = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, lambda *_a: None)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, prev)


def _run_main(m: types.ModuleType, d: Any, deps: Any) -> tuple[int, dict[str, Any] | None]:
    out = pathlib.Path(d) / "rep.json"
    rc = m.main(["--kubeconfig", "/nonexistent/kc", "--report-out", str(out), "--startup-timeout", "5",
                 "--sync-timeout", "5", "--converge-timeout", "5"], deps)
    return rc, (json.loads(out.read_text(encoding="utf-8")) if out.exists() else None)


def _k_r3_p1_6_signal_overrides_verdict(m: types.ModuleType) -> bool:
    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        base = pathlib.Path(d) / "wb"
        base.mkdir()

        class D(FakeDeps):
            def remove_workdir(self, pin: Any) -> dict[str, Any]:
                os.kill(os.getpid(), signal.SIGTERM)
                return super().remove_workdir(pin)

        rc, rep = _run_main(m, d, D(FakeApi(), str(base), harness=m,
                                    ksm_opts={"watch": {"list_errors": {"*v1.Pod": 1}}}))
        return (
            rep is not None
            and rc == 128 + signal.SIGTERM
            and rep["verdict"] == "error"
            and rep.get("interrupted") is True
            and rep.get("exit_code") == rc
            and rep.get("signal") == "SIGTERM"
            and rep["counts_for_gate"] is False
            and m.report_exit_code(rep) == rc
        )


def _k_r3_p1_6_signal_during_publication(m: types.ModuleType) -> bool:
    """SIGTERM while the report temp file is being written -> the PUBLISHED report carries it."""
    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        real_fsync = os.fsync
        fired: list[int] = []

        def fsync(fd: int) -> None:
            if not fired and ".rep.json." in os.readlink(f"/proc/self/fd/{fd}"):
                fired.append(fd)
                os.kill(os.getpid(), signal.SIGTERM)
            real_fsync(fd)

        with mock.patch.object(os, "fsync", fsync):
            rc, rep = _run_main(m, d, FakeDeps(FakeApi(), d, harness=m))
        return (
            bool(fired)
            and rep is not None
            and rc == 128 + signal.SIGTERM
            and rep.get("interrupted") is True
            and rep["verdict"] == "error"
            and rep["interrupted_signals"][-1]["during"] == "report publication"
            and m.report_exit_code(rep) == rc
        )


def _k_r3_p1_6_late_signal_absorbed(m: types.ModuleType) -> bool:
    """SIGTERM right after the atomic commit: absorbed, the exit code matches the published report."""
    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        real_replace = os.replace
        fired: list[str] = []

        def replace(src: Any, dst: Any, *a: Any, **kw: Any) -> None:
            real_replace(src, dst, *a, **kw)
            if str(dst) == "rep.json" and not fired:
                fired.append(str(dst))
                os.kill(os.getpid(), signal.SIGTERM)

        with mock.patch.object(os, "replace", replace):
            rc, rep = _run_main(m, d, FakeDeps(FakeApi(), d, harness=m))
        if not (bool(fired) and rep is not None and rep["verdict"] == "prep-pass" and not rep.get("interrupted")
                and rc == m.report_exit_code(rep) == 0):
            return False
    # A signal after write_report returned (still deferred inside run_gate) is absorbed as well.
    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        out = pathlib.Path(d) / "rep.json"

        def publish(r: dict[str, Any]) -> None:
            m.write_report(r, str(out))
            os.kill(os.getpid(), signal.SIGTERM)

        mem = m.run_gate(fast_cfg(owned=False), FakeDeps(FakeApi(), d, harness=m), publish=publish)
        disk = json.loads(out.read_text(encoding="utf-8"))
        return (not mem.get("interrupted") and mem["verdict"] == disk["verdict"] == "prep-pass"
                and m.report_exit_code(mem) == m.report_exit_code(disk) == 0)


def _k_r3_p1_6_absorb_mode(m: types.ModuleType) -> bool:
    prev_t, prev_i = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
    try:
        with m._install_signal_handlers(absorb_late=True):
            pass
        return signal.getsignal(signal.SIGTERM) == signal.SIG_IGN and signal.getsignal(signal.SIGINT) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGTERM, prev_t)
        signal.signal(signal.SIGINT, prev_i)


@contextlib.contextmanager
def _dir_fsync_fails() -> Any:
    real = os.fsync

    def fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "injected directory writeback error")
        real(fd)

    with mock.patch.object(os, "fsync", fsync):
        yield


def _k_r3_p1_7_dir_fsync_propagates(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        with _dir_fsync_fails():
            try:
                m.write_report({"verdict": "prep-pass", "errors": []}, str(pathlib.Path(d) / "rep.json"))
                return False
            except (m.GateError, OSError):
                return True


def _k_r3_p1_7_no_pass_left_on_disk(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        with _dir_fsync_fails():
            rc, rep = _run_main(m, d, FakeDeps(FakeApi(), d, harness=m))
        return rc == m.EXIT_ERROR and (
            rep is None or (rep["verdict"] == "error" and rep["counts_for_gate"] is False
                            and rep.get("exit_code") == m.EXIT_ERROR and bool(rep.get("report_publication_error")))
        )


_KC_OK = (
    "apiVersion: v1\nkind: Config\ncurrent-context: \"rk\"\nclusters:\n- name: \"rk\"\n  cluster:\n"
    "    server: \"https://127.0.0.1:6443\"\n    certificate-authority-data: Q0E=\ncontexts:\n- name: \"rk\"\n"
    "  context:\n    cluster: \"rk\"\n    user: \"admin\"\nusers:\n- name: \"admin\"\n  user:\n"
    "    client-certificate-data: Q0VSVA==\n    client-key-data: S0VZ\npreferences: {}\n"
)


def _kc_refused(m: types.ModuleType, text: str) -> bool:
    try:
        m.parse_kubeconfig_text(text, pathlib.Path("."))
    except m.GateError:
        return True
    return False


def _kc_ok(m: types.ModuleType) -> bool:
    info = m.parse_kubeconfig_text(_KC_OK, pathlib.Path("."))
    return (info.server, info.ca_pem, info.client_cert_pem, info.client_key_pem) == (
        "https://127.0.0.1:6443", b"CA", b"CERT", b"KEY")


def _k_r3_p1_8_flow_mapping(m: types.ModuleType) -> bool:
    block_user = "  user:\n    client-certificate-data: Q0VSVA==\n    client-key-data: S0VZ\n"
    flows = (
        '  user: {"as":"admin","client-certificate-data":"Q0VSVA==","client-key-data":"S0VZ"}\n',
        "  user: {as: admin, client-certificate-data: Q0VSVA==, client-key-data: S0VZ}\n",
    )
    return (_kc_ok(m) and block_user in _KC_OK and all(_kc_refused(m, _KC_OK.replace(block_user, f)) for f in flows)
            and _kc_refused(m, kc_doc(user='    token: {"as":"admin"}\n')))


def _k_r3_p1_8_duplicate_keys(m: types.ModuleType) -> bool:
    return _kc_ok(m) and _kc_refused(m, kc_doc(user="    token: a\n    token: a\n"))


def _k_r3_p1_8_nested_keys_checked(m: types.ModuleType) -> bool:
    nested = _KC_OK.replace("    client-key-data: S0VZ\n", "    client-key-data: S0VZ\n    as: system:admin\n")
    return _kc_ok(m) and nested != _KC_OK and _kc_refused(m, nested)


def _k_r3_p1_8_allowlist(m: types.ModuleType) -> bool:
    odd = _KC_OK.replace("    client-key-data: S0VZ\n", "    client-key-data: S0VZ\n    act-as: admin\n")
    return _kc_ok(m) and odd != _KC_OK and _kc_refused(m, odd)


def _k_r3_p1_8_tagged_key(m: types.ModuleType) -> bool:
    return _kc_ok(m) and all(
        _kc_refused(m, kc_doc(extra=k + ": admin\n")) for k in ("!!str as", "&a as")
    )


# Astra R4 P1-1..P1-9 killers


def _k_r4_p1_1_deferred_outside_window(m: types.ModuleType) -> bool:
    """Deferred by default: only the explicit `_cancellable()` window (outside `_defer_signals`) raises."""
    with _noop_sigterm(), m._install_signal_handlers():
        handler = signal.getsignal(signal.SIGTERM)
        try:
            handler(int(signal.SIGTERM), None)  # outside the window: only recorded
        except m.InterruptedBySignal:
            return False
        if m._PENDING_SIGNAL != int(signal.SIGTERM):
            return False
        try:
            with m._cancellable():  # a signal recorded before the window opened is raised on entry
                return False
        except m.InterruptedBySignal as exc:
            if exc.signum != int(signal.SIGTERM):
                return False
        m._SIGNAL_RAISED = False
        try:
            with m._cancellable():
                with m._defer_signals():
                    handler(int(signal.SIGINT), None)  # held back during Popen + registration...
                return False  # ...and raised right after
        except m.InterruptedBySignal as exc:
            if exc.signum != int(signal.SIGINT):
                return False
        m._SIGNAL_RAISED = False
        with m._cancellable():
            pass
        try:
            handler(int(signal.SIGTERM), None)  # the window is closed again after the body
        except m.InterruptedBySignal:
            return False
        return m._take_pending_signal() == int(signal.SIGTERM)


def _k_r4_p1_1_signal_inside_teardown_step(m: types.ModuleType) -> bool:
    """SIGTERM while teardown stops KSM after a FAILED run: cleanup completes and the report says so."""
    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        base = pathlib.Path(d) / "wb"
        base.mkdir()

        class D(FakeDeps):
            def start_ksm(self, *a: Any, **kw: Any) -> Any:
                ksm = super().start_ksm(*a, **kw)
                real_stop = ksm.stop

                def stop() -> dict[str, Any]:
                    os.kill(os.getpid(), signal.SIGTERM)
                    return real_stop()

                ksm.stop = stop  # type: ignore[method-assign]
                return ksm

        try:
            rc, rep = _run_main(m, d, D(FakeApi(), str(base), harness=m,
                                        ksm_opts={"relist": {"list_errors": {"*v1.Pod": 1}}}))
        except m.InterruptedBySignal:
            return False  # escaped from teardown: no report, cleanup cut short
        return (
            rep is not None and rc == 128 + signal.SIGTERM and rep.get("interrupted") is True
            and rep["interrupted_signals"][0]["during"] == "teardown"
            and rep["teardown"]["ok"] and rep["teardown"]["steps"][-1]["name"] == "remove work dir"
            and list(base.iterdir()) == []
        )


def _k_r4_p1_1_signal_as_window_closes(m: types.ModuleType) -> bool:
    """SIGTERM right as the window closes (`finally:` entry): deferred, teardown + publication complete."""
    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        base = pathlib.Path(d) / "wb"
        base.mkdir()
        real_exit = m._Cancellable.__exit__

        def exit_then_signal(self: Any, *exc: Any) -> bool:
            res = real_exit(self, *exc)
            os.kill(os.getpid(), signal.SIGTERM)
            return res

        with mock.patch.object(m._Cancellable, "__exit__", exit_then_signal):
            rc, rep = _run_main(m, d, FakeDeps(FakeApi(), str(base), harness=m))
        return (
            rep is not None and rc == 128 + signal.SIGTERM and rep.get("interrupted") is True
            and rep["interrupted_signals"][0]["during"] == "teardown" and rep["teardown"]["ok"]
            and list(base.iterdir()) == []
        )


def _k_r4_p1_1_atomic_exit_transition(m: types.ModuleType) -> bool:
    """The post-publication handler swap runs with both signals kernel-blocked; nothing leaks through it."""
    hits: list[int] = []
    swaps: list[bool] = []
    real_signal = signal.signal
    prev_t, prev_i = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
    real_signal(signal.SIGTERM, lambda *_a: hits.append(1))
    try:
        ctx = m._install_signal_handlers(absorb_late=False)
        ctx.__enter__()

        def spy(sig: int, handler: Any) -> Any:
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])
            swaps.append(signal.SIGTERM in mask and signal.SIGINT in mask)
            res = real_signal(sig, handler)
            os.kill(os.getpid(), signal.SIGTERM)  # lands right after each swap (prev handler already back)
            return res

        with mock.patch.object(signal, "signal", spy):
            ctx.__exit__(None, None, None)
        unblocked = signal.SIGTERM not in signal.pthread_sigmask(signal.SIG_BLOCK, [])
        return len(swaps) == 2 and all(swaps) and hits == [] and unblocked
    finally:
        real_signal(signal.SIGTERM, prev_t)
        real_signal(signal.SIGINT, prev_i)


def _signal_on_nth_lstat(n: int, name: str = "rep.json") -> tuple[Any, list[int]]:
    real = os.lstat
    count = [0]

    def lstat(path: Any, *a: Any, dir_fd: Any = None, **kw: Any) -> Any:
        if dir_fd is not None and str(path) == name:
            count[0] += 1
            if count[0] == n:
                os.kill(os.getpid(), signal.SIGTERM)
        return real(path, *a, dir_fd=dir_fd, **kw)

    return mock.patch.object(os, "lstat", lstat), count


def _k_r4_p1_2_signal_during_commit_lstat(m: types.ModuleType) -> bool:
    """SIGTERM during the destination lstat right before os.replace is applied, never absorbed as late."""
    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        patcher, count = _signal_on_nth_lstat(2)
        with patcher:
            rc, rep = _run_main(m, d, FakeDeps(FakeApi(), d, harness=m))
        return (
            count[0] >= 3 and rep is not None and rc == 128 + signal.SIGTERM
            and rep.get("interrupted") is True and rep["verdict"] == "error"
            and rep["interrupted_signals"][-1]["during"] == "report publication"
            and m.report_exit_code(rep) == rc
        )


def _sig_blocked() -> bool:
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])
    return signal.SIGTERM in mask and signal.SIGINT in mask


def _k_r4_p1_2_commit_is_kernel_blocked(m: types.ModuleType) -> bool:
    """os.replace + dir fsync run with SIGTERM/SIGINT kernel-blocked; staging (file fsync) does not."""
    events: list[tuple[str, bool]] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd: int) -> None:
        events.append(("dir-fsync" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file-fsync", _sig_blocked()))
        real_fsync(fd)

    def replace(*a: Any, **kw: Any) -> None:
        events.append(("replace", _sig_blocked()))
        real_replace(*a, **kw)

    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        with mock.patch.object(os, "fsync", fsync), mock.patch.object(os, "replace", replace):
            meta = m.write_report({"verdict": "prep-pass", "errors": []}, str(pathlib.Path(d) / "rep.json"))
    return (events == [("file-fsync", False), ("replace", True), ("dir-fsync", True)] and not _sig_blocked()
            and meta.get("committed") is True)


def _k_r4_p1_2_post_commit_signal_drained(m: types.ModuleType) -> bool:
    """A signal arriving after the commit point is drained while blocked (absorbed), never delivered later."""
    hits: list[int] = []
    prev = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, lambda *_a: hits.append(1))
    real_replace = os.replace

    def replace(src: Any, dst: Any, *a: Any, **kw: Any) -> None:
        real_replace(src, dst, *a, **kw)
        if str(dst) == "rep.json":
            os.kill(os.getpid(), signal.SIGTERM)

    try:
        with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
            out = pathlib.Path(d) / "rep.json"
            with mock.patch.object(os, "replace", replace):
                meta = m.write_report({"verdict": "prep-pass", "errors": []}, str(out))
            data = json.loads(out.read_text(encoding="utf-8"))
        return hits == [] and meta["absorbed_signals"] == [int(signal.SIGTERM)] and data["verdict"] == "prep-pass"
    finally:
        signal.signal(signal.SIGTERM, prev)


_KC_MULTI = (
    "apiVersion: v1\nkind: Config\ncurrent-context: active\n"
    "contexts:\n- name: inactive\n  context:\n    cluster: other\n    user: admin\n"
    "- name: active\n  context:\n    cluster: rk\n    user: anon\n"
    "clusters:\n- name: rk\n  cluster:\n    server: https://127.0.0.1:6443\n"
    "- name: other\n  cluster:\n    server: https://127.0.0.9:9999\n    certificate-authority-data: Q0E=\n"
    "users:\n- name: anon\n  user: {}\n- name: admin\n  user:\n    token: INACTIVE-SECRET\n"
    "    client-certificate-data: Q0VSVA==\n    client-key-data: S0VZ\n"
)


def _k_r4_p1_3_active_context_only(m: types.ModuleType) -> bool:
    """Anonymous active user + token/cert on an inactive user: the inactive credentials are never used."""
    info = m.parse_kubeconfig_text(_KC_MULTI, pathlib.Path("."))
    return (info.server, info.token, info.client_cert_pem, info.client_key_pem, info.ca_pem, info.insecure) == (
        "https://127.0.0.1:6443", None, None, None, None, False)


def _k_r4_p1_3_unresolved_or_ambiguous_refused(m: types.ModuleType) -> bool:
    bad = (
        _KC_MULTI.replace("current-context: active\n", ""),
        _KC_MULTI.replace("current-context: active\n", "current-context: nope\n"),
        _KC_MULTI.replace("    cluster: rk\n    user: anon\n", "    cluster: gone\n    user: anon\n"),
        _KC_MULTI.replace("    cluster: rk\n    user: anon\n", "    cluster: rk\n    user: gone\n"),
        _KC_MULTI.replace("    cluster: rk\n    user: anon\n", "    cluster: rk\n"),
        _KC_MULTI.replace("- name: admin\n", "- name: anon\n"),
        _KC_MULTI.replace("- name: other\n", "- name: rk\n"),
        _KC_MULTI.replace("- name: inactive\n", "- name: active\n"),
        _KC_MULTI.replace("- name: anon\n  user: {}\n", "- name: anon\n"),
    )
    return all(b != _KC_MULTI for b in bad) and all(_kc_refused(m, b) for b in bad) and _k_r4_p1_3_active_context_only(m)


def _k_r4_p1_4_space_before_colon(m: types.ModuleType) -> bool:
    def yaml_refused(text: str) -> bool:
        try:
            m.parse_kubeconfig_yaml(text)
        except m.GateError:
            return True
        return False

    return (
        all(yaml_refused(t) for t in ("as : admin\n", "user :\n  token: x\n", "token: a\ntoken : b\n",
                                      "a:\n  token  : b\n", "- as : admin\n"))
        and _kc_refused(m, kc_doc(user="    token: tok\n    as : admin\n"))
        and _kc_refused(m, kc_doc(user="    token: a\n    token : b\n"))
        and _kc_refused(m, kc_doc().replace("    user: admin\n", "    user : admin\n"))
        and _kc_refused(m, kc_doc().replace("  user:\n    token: tok\n", "  user :\n    token: tok\n"))
        and _kc_ok(m)
    )


def _rewrites_refused(fd: int, proc_path: str, size: int) -> bool:
    attempts: list[Callable[[], Any]] = [
        lambda: os.pwrite(fd, b"X", 0),
        lambda: os.ftruncate(fd, 1),
        lambda: os.ftruncate(fd, size + 64),
        lambda: os.pwrite(fd, b"tail", size),
    ]

    def reopen_and_write() -> None:
        wfd = os.open(proc_path, os.O_WRONLY)
        try:
            os.write(wfd, b"server: https://203.0.113.9:6443\n")
        finally:
            os.close(wfd)

    attempts.append(reopen_and_write)
    for attempt in attempts:
        try:
            attempt()
            return False
        except OSError:
            pass
    return True


def _k_r4_p1_5_memfd_sealed_against_rewrite(m: types.ModuleType) -> bool:
    """Even the owner cannot rewrite the staged kubeconfig in place (write / truncate / grow / reopen)."""
    pf = m.materialize_pinned_kubeconfig(PLAIN_INFO)
    try:
        want = os.pread(pf.fd, 1 << 20, 0)
        need = _SEALS_NEED
        seals = fcntl.fcntl(pf.fd, _F_GET_SEALS)
        refused = _rewrites_refused(pf.fd, pf.proc_path(), len(want))
        pf.verify()
        return (seals & need == need and refused and os.pread(pf.fd, 1 << 20, 0) == want
                and want == m.render_pinned_kubeconfig(PLAIN_INFO)
                and os.readlink(pf.proc_path()).startswith("/memfd:" + m.KSM_KUBECONFIG_MEMFD_NAME))
    finally:
        pf.close()


def _k_r4_p1_5_unsealed_memfd_refused(m: types.ModuleType) -> bool:
    """A memfd with the right bytes but no seals is never handed to KSM."""
    data = m.render_pinned_kubeconfig(PLAIN_INFO)
    fd = os.memfd_create("rk-ksm-kubeconfig", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    os.write(fd, data)
    fake_kc = m.SealedKubeconfig(fd, len(data), hashlib.sha256(data).hexdigest())
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        tmp = pathlib.Path(d)
        fake, marker = _fake_ksm_reader(tmp)
        exe = _seal_fake(m, fake)
        seen: list[Any] = []
        try:
            try:
                m.start_ksm_process(exe, fake_kc, tmp, "watch", 10, on_spawn=seen.append)
            except m.GateError as exc:
                return not seen and not marker.exists() and not isinstance(exc, m.VerificationError)
            return False
        finally:
            for k in seen:
                k.stop()
            fake_kc.close()
            exe.close()


def _k_r4_p1_5_digest_checked(m: types.ModuleType) -> bool:
    """A sealed memfd whose bytes differ from the validated target's is refused."""
    want = m.render_pinned_kubeconfig(PLAIN_INFO)
    other = m.seal_kubeconfig_bytes(want.replace(b"127.0.0.1", b"127.0.0.9"))
    try:
        swapped = m.SealedKubeconfig(other.fd, len(want), hashlib.sha256(want).hexdigest())
        try:
            swapped.verify()
            return False
        except m.GateError:
            return True
    finally:
        other.close()


def _k_r4_p1_5_watch_and_relist_read_same_rewound(m: types.ModuleType) -> bool:
    """Watch and relist read the SAME sealed bytes, by path AND by the inherited FD (offset rewound)."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        tmp = pathlib.Path(d)
        pf = m.materialize_pinned_kubeconfig(PLAIN_INFO)
        try:
            want = os.pread(pf.fd, 1 << 20, 0)
            fw, mw = _fake_ksm_reader(tmp, "-watch")
            fr, mr = _fake_ksm_reader(tmp, "-relist")
            sw = _launch_reader(m, fw, pf, tmp, "watch")
            refused = _rewrites_refused(pf.fd, pf.proc_path(), len(want))  # owner tries to swap it in between
            sr = _launch_reader(m, fr, pf, tmp, "relist")
        finally:
            pf.close()
        got = []
        for marker in (mw, mr):
            path, _, data = (marker.read_bytes() if marker.exists() else b"").partition(b"\n")
            direct = pathlib.Path(str(marker) + ".direct")
            got.append((path.startswith(b"/proc/self/fd/"), data, direct.read_bytes() if direct.exists() else b""))
        return len(sw) == 1 and len(sr) == 1 and refused and got == [(True, want, want), (True, want, want)]


def _k_r4_p1_6_lost_before_teardown_not_stopped(m: types.ModuleType) -> bool:
    proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    proc.wait(timeout=10)
    calls: list[Any] = []
    with mock.patch.object(os, "killpg", side_effect=lambda *a: calls.append(a)):
        res = m.stop_process_group(proc)
    return (calls == [] and res.get("stopped") is False and res.get("lost_child") is True
            and res.get("ok") is False and res.get("group_signalled") is False)


def _k_r4_p1_6_teardown_preserves_workdir(m: types.ModuleType) -> bool:
    """A KSM leader reaped before teardown fails teardown and keeps the work dir (stragglers may live)."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        proc.wait(timeout=10)
        pin = m.make_workdir(d)
        try:
            state = m.RunState(workdir_pin=pin, workdir=pin.path)
            state.ksms.append(m.KsmProcess("watch", proc, 1, 2, pin.path / "ksm-watch.log"))
            out = m.teardown(fast_cfg(owned=False), FakeDeps(FakeApi(), d, harness=m), state)
            steps = {s["name"]: s for s in out["steps"]}
            return (pin.path.is_dir() and not out["ok"]
                    and steps["stop kube-state-metrics (watch)"].get("stopped") is False
                    and steps["remove work dir"].get("skipped") is True)
        finally:
            m.close_workdir_pin(pin)


class _CallStubApi(_StubApi):
    def __init__(self, status: int, data: Any) -> None:
        super().__init__(status, data)
        self.calls: list[tuple[str, str]] = []

    def request(self, method: str, path: str, body: Any = None, **kw: Any) -> tuple[int, Any]:
        self.calls.append((method, path))
        return super().request(method, path, body, **kw)


_R4_LABEL = (mod.RUN_LABEL_KEY, "ksm-t0k3n")
_R4_SC = mod.SeedObject("storageclasses", "ksm-t0k3n-sc", None,
                        {"metadata": {"name": "ksm-t0k3n-sc", "labels": {_R4_LABEL[0]: _R4_LABEL[1]}}})


def _k_r4_p1_7_post_uid_strict(m: types.ModuleType) -> bool:
    """A 2xx POST without a non-empty string UID never clears the intent; it is a protocol error."""
    obj = m.SeedObject(_R4_SC.resource, _R4_SC.name, None, copy.deepcopy(_R4_SC.body))
    for data in ({"metadata": {"uid": 7}}, {"metadata": {"uid": {"a": "b"}}}, {"metadata": {"uid": ["u"]}},
                 {"metadata": {"uid": ""}}, {"metadata": {"uid": True}}, {"metadata": {}}, {"metadata": "x"}, {}):
        state = m.RunState()
        try:
            m._create(_StubApi(201, data), state, obj, lambda: 0.0)
            return False
        except m.VerificationError as exc:
            if "protocol error" not in str(exc):
                return False
        if state.created or len(state.pending_creates) != 1 or len(state.protocol_errors) != 1:
            return False
    state = m.RunState()
    m._create(_StubApi(201, {"metadata": {"uid": "u-1"}}), state, obj, lambda: 0.0)
    return [c.uid for c in state.created] == ["u-1"] and state.pending_creates == [] and not state.protocol_errors


def _k_r4_p1_8_foreign_object_never_resolves(m: types.ModuleType) -> bool:
    """A foreign object at the name is left untouched AND the ambiguous intent stays unresolved."""
    foreign = {"metadata": {"name": "ksm-t0k3n-sc", "uid": "foreign-uid", "labels": {_R4_LABEL[0]: "other-run"}}}
    state = m.RunState()
    intent = m.CreateIntent("storageclasses", "ksm-t0k3n-sc", None, _R4_LABEL)
    state.pending_creates.append(intent)
    res = m._reconcile_intent(_StubApi(200, foreign), state, intent)
    if res.get("ok") or res.get("outcome") != "foreign_object_present" or intent not in state.pending_creates:
        return False
    api = _CallStubApi(200, foreign)
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        st = m.RunState(api=api, owned=False)
        st.pending_creates.append(intent)
        out = m.teardown(fast_cfg(owned=False, create_settle_timeout=2.0), FakeDeps(FakeApi(), d, harness=m), st)
    rec = [s for s in out["steps"] if s["name"].startswith("reconcile storageclasses/")]
    return (
        not out["ok"]
        and out.get("unresolved_creates") == [{"resource": "storageclasses", "name": "ksm-t0k3n-sc", "namespace": None}]
        and len(rec) == 1 and rec[0].get("last_outcome") == "foreign_object_present"
        and len(api.calls) >= 2 and all(mth == "GET" for mth, _ in api.calls)
        and intent in st.pending_creates and not st.created
    )


@contextlib.contextmanager
def _publication_faults(*, dir_fsync_failures: int | None, read_only_after_commit: bool) -> Any:
    """Directory fsync fails for the first N calls (None: always); optionally EROFS for creates/unlinks after commit."""
    real_fsync, real_open, real_unlink, real_replace = os.fsync, os.open, os.unlink, os.replace
    st = {"dir_fsyncs": 0, "committed": False}

    def fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            st["dir_fsyncs"] += 1
            if dir_fsync_failures is None or st["dir_fsyncs"] <= dir_fsync_failures:
                raise OSError(errno.EIO, "injected directory writeback error")
        real_fsync(fd)

    def replace(src: Any, dst: Any, *a: Any, **kw: Any) -> None:
        real_replace(src, dst, *a, **kw)
        if str(dst) == "rep.json":
            st["committed"] = True

    def open_(path: Any, flags: int, mode: int = 0o777, *, dir_fd: Any = None) -> int:
        if read_only_after_commit and st["committed"] and dir_fd is not None and flags & os.O_CREAT:
            raise OSError(errno.EROFS, "injected read-only file system")
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def unlink(path: Any, *, dir_fd: Any = None) -> None:
        if read_only_after_commit and st["committed"] and dir_fd is not None:
            raise OSError(errno.EROFS, "injected read-only file system")
        real_unlink(path, dir_fd=dir_fd)

    with mock.patch.object(os, "fsync", fsync), mock.patch.object(os, "replace", replace), \
            mock.patch.object(os, "open", open_), mock.patch.object(os, "unlink", unlink):
        yield st


def _k_r4_p1_9_retraction_outcomes(m: types.ModuleType) -> bool:
    """`ReportPublicationError.retraction` reports exactly what is left; nothing is suppressed."""
    got = []
    for failures, read_only in ((1, False), (1, True), (None, False)):
        with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
            with _publication_faults(dir_fsync_failures=failures, read_only_after_commit=read_only):
                try:
                    m.write_report({"verdict": "prep-pass", "errors": []}, str(pathlib.Path(d) / "rep.json"))
                    return False
                except m.ReportPublicationError as exc:
                    r = exc.retraction
                    got.append((r["ok"], r["replaced"], r["unlinked"], r["durable"], bool(r["errors"]),
                                ("RETRACTION FAILED" in str(exc)) != r["ok"]))
    return got == [(True, True, False, True, False, True), (False, False, False, False, True, True),
                   (False, True, False, False, True, True)]


def _k_r4_p1_9_successful_retraction(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        err = io.StringIO()
        with _publication_faults(dir_fsync_failures=1, read_only_after_commit=False), contextlib.redirect_stderr(err):
            rc, rep = _run_main(m, d, FakeDeps(FakeApi(), d, harness=m))
        text = err.getvalue()
        return (rc == m.EXIT_ERROR and rep is not None and rep["verdict"] == "error"
                and rep["exit_code"] == m.EXIT_ERROR and rep["counts_for_gate"] is False
                and bool(rep.get("report_publication_error"))
                and "publication_error" in text and "retraction_failed" not in text)


def _k_r4_p1_9_read_only_retraction_failure(m: types.ModuleType) -> bool:
    """Retraction impossible (read-only): exit 2, `retraction_failed` on stderr AND in the in-memory report."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        err = io.StringIO()
        with _publication_faults(dir_fsync_failures=1, read_only_after_commit=True), contextlib.redirect_stderr(err):
            rc, _ = _run_main(m, d, FakeDeps(FakeApi(), d, harness=m))
        text = err.getvalue()
        if not (rc == m.EXIT_ERROR and "retraction_failed" in text and "publication_error" in text):
            return False
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        errors: list[Any] = []
        with _publication_faults(dir_fsync_failures=1, read_only_after_commit=True):
            rep = m.run_gate(fast_cfg(owned=False), FakeDeps(FakeApi(), d, harness=m),
                             publish=lambda r: errors.append(m.publish_report(r, str(pathlib.Path(d) / "rep.json"))))
        return (bool(errors) and errors[0] is not None and rep.get("retraction_failed") is True
                and bool(rep.get("publication_error")) and rep["retraction"]["ok"] is False)


# -- Astra R5 killers ---------------------------------------------------------------------


def _k_r5_p1_1_take_pending_is_atomic(m: types.ModuleType) -> bool:
    """SIGTERM between teardown's read and clear of the pending signal: never discarded (CLI run)."""
    fired: list[int] = []

    def local(frame: Any, event: str, _arg: Any) -> Any:
        if event == "line" and not fired and "sig" in frame.f_locals:
            fired.append(frame.f_lineno)  # `sig` was read, the clear is the next line
            os.kill(os.getpid(), signal.SIGTERM)
        return local

    def tracer(frame: Any, event: str, _arg: Any) -> Any:
        if (event == "call" and not fired and frame.f_code.co_name == "_take_pending_signal"
                and frame.f_globals is m.__dict__ and frame.f_back is not None
                and frame.f_back.f_code.co_name == "run_gate"):
            return local
        return None

    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        prev = sys.gettrace()
        sys.settrace(tracer)
        try:
            rc, rep = _run_main(m, d, FakeDeps(FakeApi(), d, harness=m))
        finally:
            sys.settrace(prev)
    return (
        bool(fired) and rep is not None and rc == 128 + signal.SIGTERM and rep.get("interrupted") is True
        and rep["verdict"] == "error" and rep["counts_for_gate"] is False and m.report_exit_code(rep) == rc
    )


def _foreign_namespaced_create(resource: str = "configmaps") -> Callable[[str, str, Any, "FakeApi"], None]:
    """Right before our POST of `resource`, a FOREIGN object takes the name and our POST's answer is lost."""
    def hook(method: str, path: str, body: Any, api: "FakeApi") -> None:
        segs = [s for s in path.split("/") if s]
        if method == "POST" and segs[-1:] == [resource] and "namespaces" in segs[:-1] and isinstance(body, dict):
            ns = segs[segs.index("namespaces") + 1]
            name = body["metadata"]["name"]
            if (resource, ns, name) not in api.store:
                api._put((resource, ns, name), {"metadata": {"name": name, "namespace": ns,
                                                             "labels": {"owner": "someone-else"}}})
            raise TimeoutError(f"lost POST response for {resource}/{name}")
    return hook


def _k_r5_p1_2_namespace_preserved_for_unresolved_create(m: types.ModuleType) -> bool:
    """A foreign object inside the run namespace (ambiguous create): the namespace is NOT deleted (no cascade)."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi(on_before_request=_foreign_namespaced_create())
        rep = m.run_gate(fast_cfg(owned=False, create_settle_timeout=2.0), FakeDeps(api, d, harness=m))
        ns = rep.get("run", {}).get("namespace")
        foreign = [k for k, o in api.store.items() if k[0] == "configmaps"
                   and (o["metadata"].get("labels") or {}).get("owner") == "someone-else"]
        steps = {s["name"]: s for s in rep["teardown"]["steps"]}
        ns_step = steps.get(f"delete namespaces/{ns}", {})
        return (
            bool(ns) and len(foreign) == 1 and foreign[0][1] == ns and ("namespaces", None, ns) in api.store
            and rep["verdict"] == "fail" and rep["teardown"]["ok"] is False
            and ns_step.get("preserved") is True and ns_step.get("ok") is False
            and not any(mth == "DELETE" and p.endswith(f"/namespaces/{ns}") for mth, p in api.calls)
            and rep["teardown"].get("preserved_namespaces", [{}])[0].get("namespace") == ns
        )


def _k_r5_p1_2_namespace_preserved_for_uid_replaced(m: types.ModuleType) -> bool:
    """Teardown finds a foreign object (other UID) at one of our names in the namespace: no namespace DELETE."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi()
        ns_obj = api._put(("namespaces", None, "ksm-ns"), {"metadata": {"name": "ksm-ns"}})
        api._put(("configmaps", "ksm-ns", "cm"), {"metadata": {"name": "cm", "uid": "foreign-uid"}})
        st = m.RunState(api=api, owned=False)
        st.created = [m.CreatedObject("namespaces", "ksm-ns", None, ns_obj["metadata"]["uid"]),
                      m.CreatedObject("configmaps", "cm", "ksm-ns", "our-uid")]
        out = m.teardown(fast_cfg(owned=False), FakeDeps(api, d, harness=m), st)
        steps = {s["name"]: s for s in out["steps"]}
        return (
            not out["ok"] and steps["delete configmaps/cm"].get("confirmed") == "uid_replaced"
            and steps["delete namespaces/ksm-ns"].get("preserved") is True
            and ("configmaps", "ksm-ns", "cm") in api.store and ("namespaces", None, "ksm-ns") in api.store
            and ("DELETE", "/api/v1/namespaces/ksm-ns") not in api.calls
        )


class _MethodStubApi:
    def __init__(self, responses: dict[str, tuple[int, Any]]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, str]] = []

    def request(self, method: str, path: str, body: Any = None, **_kw: Any) -> tuple[int, Any]:
        self.calls.append((method, path))
        status, data = self.responses[method]
        return status, copy.deepcopy(data)


_R5_BAD_UIDS = (12345, 0, ["x"], {"a": 1}, "", None, True)


def _malformed_get_after_delete(m: types.ModuleType, delete_status: int) -> bool:
    rec = m.CreatedObject("configmaps", "cm", "ns", "our-uid")
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        deps = FakeDeps(FakeApi(), d, harness=m)
        for bad in _R5_BAD_UIDS:
            for data in ({"metadata": {"uid": bad}},) + (({}, {"metadata": "x"}) if bad is None else ()):
                api = _MethodStubApi({"DELETE": (delete_status, {}), "GET": (200, data)})
                res = m._delete_and_confirm(api, deps, rec, 5.0, 0.5)
                if res.get("ok") is not False or res.get("protocol_error") is not True or res.get("confirmed"):
                    return False
        api = _MethodStubApi({"DELETE": (delete_status, {}), "GET": (200, {"metadata": {"uid": "other-uid"}})})
        ok = m._delete_and_confirm(api, deps, rec, 5.0, 0.5)
        return ok.get("ok") is True and ok.get("confirmed") == "uid_replaced"


def _k_r5_p1_3_malformed_uid_after_202(m: types.ModuleType) -> bool:
    return _malformed_get_after_delete(m, 202)


def _k_r5_p1_3_malformed_uid_after_409(m: types.ModuleType) -> bool:
    return _malformed_get_after_delete(m, 409)


def _k_r5_p1_3_protocol_error_recorded(m: types.ModuleType) -> bool:
    """Teardown AND the delete phase record a malformed post-DELETE UID as a protocol error (never clean)."""
    api = _MethodStubApi({"DELETE": (202, {}), "GET": (200, {"metadata": {"uid": 12345}})})
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        deps = FakeDeps(FakeApi(), d, harness=m)
        st = m.RunState(api=api, owned=False)
        st.created = [m.CreatedObject("storageclasses", "sc", None, "our-uid")]
        out = m.teardown(fast_cfg(owned=False), deps, st)
        st2 = m.RunState(api=api, owned=False)
        st2.created = [m.CreatedObject("storageclasses", "sc", None, "our-uid")]
        obj = m.SeedObject("storageclasses", "sc", None, {"metadata": {"name": "sc"}})
        try:
            m._delete(api, deps, fast_cfg(owned=False), st2, obj)
            return False
        except m.VerificationError as exc:
            phase_ok = "protocol error" in str(exc)
    return (not out["ok"] and len(st.protocol_errors) == 1 and "protocol error" in st.protocol_errors[0]
            and phase_ok and len(st2.protocol_errors) == 1 and len(st2.created) == 1)


def _k_r5_p1_4_unquoted_null_context_refused(m: types.ModuleType) -> bool:
    """`current-context: null` / `~` is unset (YAML null), never the entry literally named "null" / "~"."""
    for plain, quoted in (("null", '"null"'), ("~", "'~'"), ("NULL", '"NULL"'), ("Null", "'Null'")):
        text = kc_doc().replace("current-context: rk\n", f"current-context: {plain}\n").replace(
            "- name: rk\n  context:", f"- name: {quoted}\n  context:")
        if not _kc_refused(m, text):
            return False
        ok = text.replace(f"current-context: {plain}\n", f"current-context: {quoted}\n")
        if m.parse_kubeconfig_text(ok, pathlib.Path(".")).token != "tok":
            return False
    doc = m.parse_kubeconfig_yaml("a: null\nb: ~\nc: 'null'\nd: \"~\"\ne: nullx\nf:\n- null\n")
    return doc == {"a": None, "b": None, "c": "null", "d": "~", "e": "nullx", "f": [None]}


def _k_r5_p1_4_null_key_refused(m: types.ModuleType) -> bool:
    for text in ("null: x\n", "~: x\n", "a:\n  NULL: y\n"):
        try:
            m.parse_kubeconfig_yaml(text)
            return False
        except m.GateError:
            pass
    return m.parse_kubeconfig_yaml('"null": x\n') == {"null": "x"}


_R5_SECRET = "s3cr3t-pw"


def _k_r5_p1_5_userinfo_url_refused(m: types.ModuleType) -> bool:
    """A server URL with userinfo is refused before anything connects, and the error never echoes it."""
    for server in (f"https://alice:{_R5_SECRET}@127.0.0.1:6443", f"https://{_R5_SECRET}@127.0.0.1:6443",
                   f"https://:{_R5_SECRET}@127.0.0.1:6443/base", f"http://alice:{_R5_SECRET}@127.0.0.1:6443"):
        try:
            m.parse_kubeconfig_text(kc_doc(cluster=f"    server: {server}\n"), pathlib.Path("."))
            return False
        except m.GateError as exc:
            if _R5_SECRET in str(exc) or "alice" in str(exc):
                return False
    info = m.parse_kubeconfig_text(kc_doc(cluster="    server: https://127.0.0.1:6443/base\n"), pathlib.Path("."))
    return info.server == "https://127.0.0.1:6443/base" and info.base_path == "/base"


def _k_r5_p1_5_render_refuses_userinfo(m: types.ModuleType) -> bool:
    info = m.KubeconfigInfo(f"https://alice:{_R5_SECRET}@127.0.0.1:1", "127.0.0.1", 1, None, None, None, "tok", True)
    try:
        m.render_pinned_kubeconfig(info)
        return False
    except m.GateError as exc:
        return _R5_SECRET not in str(exc)


def _k_r5_p1_5_userinfo_never_reported(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi()
        api.kubeconfig_info = m.KubeconfigInfo(f"https://alice:{_R5_SECRET}@127.0.0.1:6443", "127.0.0.1", 6443,
                                               None, None, None, "tok", False)
        rep = m.run_gate(fast_cfg(owned=False), FakeDeps(api, d, harness=m))
        return rep["verdict"] != "prep-pass" and _R5_SECRET not in json.dumps(rep) and not rep["counts_for_gate"]


def _script_writing(tmp: pathlib.Path, tag: str) -> str:
    return (f"#!{sys.executable}\nimport os\n"
            f"open(os.path.join({str(tmp)!r}, '{tag}.' + str(os.getpid())), 'w').write('{tag}')\n")


def _k_r5_p1_6_both_launches_exec_sealed_bytes(m: types.ModuleType) -> bool:
    """Swap the on-disk binary (in place AND by rename) after sealing: watch + relist exec the verified bytes."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        tmp = pathlib.Path(d)
        marks = tmp / "marks"
        marks.mkdir()
        binp = tmp / "kube-state-metrics"
        binp.write_text(_script_writing(marks, "VERIFIED"), encoding="utf-8")
        os.chmod(binp, 0o755)
        exe = _seal_fake(m, binp)
        pf = m.materialize_pinned_kubeconfig(PLAIN_INFO)
        try:
            binp.write_text(_script_writing(marks, "SWAPPED"), encoding="utf-8")  # rewritten in place
            sw = _launch_reader(m, exe, pf, tmp, "watch")
            evil = tmp / "evil"
            evil.write_text(_script_writing(marks, "SWAPPED"), encoding="utf-8")
            os.chmod(evil, 0o755)
            os.replace(evil, binp)  # replaced by rename
            sr = _launch_reader(m, exe, pf, tmp, "relist")
            exe.verify()
        finally:
            pf.close()
            exe.close()
        got = sorted(p.name.split(".")[0] for p in marks.iterdir())
        return len(sw) == 1 and len(sr) == 1 and got == ["VERIFIED", "VERIFIED"] and exe.fd == -1


def _k_r5_p1_6_launch_reverifies_exec_memfd(m: types.ModuleType) -> bool:
    """The exec FD swapped for an unsealed file (same number) after sealing: refused, nothing spawned."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        tmp = pathlib.Path(d)
        marks = tmp / "marks"
        marks.mkdir()
        binp = tmp / "kube-state-metrics"
        binp.write_text(_script_writing(marks, "VERIFIED"), encoding="utf-8")
        os.chmod(binp, 0o755)
        exe = _seal_fake(m, binp)
        evil = tmp / "evil"
        evil.write_text(_script_writing(marks, "SWAPPED"), encoding="utf-8")
        os.chmod(evil, 0o755)
        other = os.open(evil, os.O_RDONLY)
        os.dup2(other, exe.fd)
        os.close(other)
        pf = m.materialize_pinned_kubeconfig(PLAIN_INFO)
        seen: list[Any] = []
        try:
            try:
                m.start_ksm_process(exe, pf, tmp, "watch", 10, on_spawn=seen.append)
            except m.GateError as exc:
                refused = not isinstance(exc, m.VerificationError)
            else:
                refused = False
        finally:
            for k in seen:
                k.stop()
            pf.close()
            exe.close()
        return refused and not seen and list(marks.iterdir()) == []


def _k_r5_p1_6_seal_checks_digest(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        binp = pathlib.Path(d) / "kube-state-metrics"
        binp.write_bytes(b"#!/bin/true\n")
        try:
            m.seal_verified_executable(binp, "0" * 64).close()
            return False
        except m.GateError:
            pass
        exe = _seal_fake(m, binp)
        try:
            need = _SEALS_NEED
            return (fcntl.fcntl(exe.fd, _F_GET_SEALS) & need == need
                    and _rewrites_refused(exe.fd, exe.proc_path(), exe.size)
                    and os.readlink(exe.proc_path()).startswith("/memfd:" + m.KSM_EXEC_MEMFD_NAME))
        finally:
            exe.close()


def _k_r5_p1_6_real_deps_seal_and_self_report(m: types.ModuleType) -> bool:
    """RealDeps hands out the sealed exec memfd; the version/help self-report runs it, not the on-disk copy."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        tmp = pathlib.Path(d)
        src = tmp / "ksm-src"
        src.write_text(f"#!{sys.executable}\nprint('kube-state-metrics, version VERIFIED')\n", encoding="utf-8")
        os.chmod(src, 0o755)
        plat = m.host_platform()
        pin = {**PIN, "platforms": {plat: {"binary_sha256": hashlib.sha256(src.read_bytes()).hexdigest()}}}
        cfg = fast_cfg(owned=False, ksm_bin=str(src), cache_dir=str(tmp / "cache"), offline=True)
        wd = tmp / "wd"
        wd.mkdir()
        exe, info = m.RealDeps().ensure_ksm_binary(cfg, {**VERSIONS, "kube-state-metrics": pin}, wd)
        try:
            if not isinstance(exe, m.SealedExecutable) or info.get("exec") != exe.describe():
                return False
            pathlib.Path(info["path"]).chmod(0o700)
            pathlib.Path(info["path"]).write_text(f"#!{sys.executable}\nprint('SWAPPED')\n", encoding="utf-8")
            text = m.RealDeps().ksm_self_report(exe)["version_text"]
        finally:
            if isinstance(exe, m.SealedMemfd):
                exe.close()
        return "VERIFIED" in text and "SWAPPED" not in text


def _k_r5_p1_6_teardown_closes_exec_memfd(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        binp = pathlib.Path(d) / "kube-state-metrics"
        binp.write_bytes(b"#!/bin/true\n")
        exe = _seal_fake(m, binp)
        fd = exe.fd
        try:
            m.teardown(fast_cfg(owned=False), FakeDeps(FakeApi(), d, harness=m), m.RunState(ksm_executable=exe))
            try:
                os.fstat(fd)
                return False  # still open
            except OSError:
                return exe.fd == -1
        finally:
            exe.close()


def _wait_zombie(m: types.ModuleType, proc: subprocess.Popen[Any]) -> None:
    deadline = time.monotonic() + 10
    while m._leader_state(proc) != m.LEADER_EXITED_UNREAPED and time.monotonic() < deadline:
        time.sleep(0.01)


def _killpg_eperm_on(sigs_to_fail: tuple[int, ...], calls: list[int]) -> Callable[[int, int], None]:
    real = os.killpg

    def killpg(pgid: int, sig: int) -> None:
        calls.append(int(sig))
        if int(sig) in sigs_to_fail:
            raise PermissionError(errno.EPERM, "Operation not permitted (injected)")
        real(pgid, sig)

    return killpg


def _k_r5_p1_7_zombie_group_kill_eperm(m: types.ModuleType) -> bool:
    proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _wait_zombie(m, proc)
    calls: list[int] = []
    with mock.patch.object(os, "killpg", _killpg_eperm_on((int(signal.SIGKILL),), calls)):
        res = m.stop_process_group(proc, require_alive=False)
    proc.wait(timeout=5) if proc.returncode is None else None
    return (calls == [int(signal.SIGKILL)] and res.get("stopped") is False and res.get("ok") is False
            and res.get("group_kill_failed") is True and "not permitted" in res.get("error", ""))


def _k_r5_p1_7_straggler_kill_eperm(m: types.ModuleType) -> bool:
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    calls: list[int] = []
    try:
        with mock.patch.object(os, "killpg", _killpg_eperm_on((int(signal.SIGKILL),), calls)):
            res = m.stop_process_group(proc, grace_s=5)
        return (calls == [int(signal.SIGTERM), int(signal.SIGKILL)] and res.get("stopped") is False
                and res.get("ok") is False and res.get("group_kill_failed") is True)
    finally:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=5)


def _k_r5_p1_7_sigkill_eperm(m: types.ModuleType) -> bool:
    proc = subprocess.Popen(
        [sys.executable, "-c",
         "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('ready', flush=True); time.sleep(1.0)"],
        start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    calls: list[int] = []
    try:
        if proc.stdout is not None:
            proc.stdout.readline()
        with mock.patch.object(os, "killpg", _killpg_eperm_on((int(signal.SIGKILL),), calls)):
            res = m.stop_process_group(proc, grace_s=0.2)
        return (calls == [int(signal.SIGTERM), int(signal.SIGKILL)] and res.get("stopped") is False
                and res.get("ok") is False and res.get("group_kill_failed") is True)
    finally:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()


def _k_r5_p1_7_teardown_keeps_workdir(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _wait_zombie(m, proc)
        pin = m.make_workdir(d)
        try:
            state = m.RunState(workdir_pin=pin, workdir=pin.path)
            state.ksms.append(m.KsmProcess("watch", proc, 1, 2, pin.path / "ksm-watch.log"))
            with mock.patch.object(os, "killpg", _killpg_eperm_on((int(signal.SIGKILL),), [])):
                out = m.teardown(fast_cfg(owned=False), FakeDeps(FakeApi(), d, harness=m), state)
            steps = {s["name"]: s for s in out["steps"]}
            return (pin.path.is_dir() and not out["ok"]
                    and steps["stop kube-state-metrics (watch)"].get("stopped") is False
                    and steps["remove work dir"].get("skipped") is True)
        finally:
            m.close_workdir_pin(pin)
            if proc.returncode is None:
                proc.wait(timeout=5)


def _k_r5_p1_8_publishers_serialized(m: types.ModuleType) -> bool:
    """Astra's interleaving: B publishes right after A's rename, then A's dir fsync fails.

    Serialized: B cannot commit until A's publication (incl. its retraction) is
    over, A retracts only its OWN report, and B's report is what stays.
    """
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        out = pathlib.Path(d) / "rep.json"
        main_tid = threading.get_ident()
        b_res: dict[str, Any] = {}
        b_done = threading.Event()
        during_a: list[bool] = []
        real_fsync = os.fsync

        def writer_b() -> None:
            try:
                b_res["meta"] = m.write_report({"verdict": "prep-pass", "writer": "B", "errors": []}, str(out))
            except BaseException as exc:  # noqa: BLE001 - reported to the killer
                b_res["exc"] = exc
            finally:
                b_done.set()

        thread_b = threading.Thread(target=writer_b, daemon=True)

        def fsync(fd: int) -> None:
            if threading.get_ident() == main_tid and stat.S_ISDIR(os.fstat(fd).st_mode) and not during_a:
                thread_b.start()  # B publishes to the same destination right after A's rename...
                during_a.append(b_done.wait(2.0))
                raise OSError(errno.EIO, "injected directory writeback error")  # ...then A's dir fsync fails
            real_fsync(fd)

        a_exc: Any = None
        with mock.patch.object(os, "fsync", fsync):
            try:
                m.write_report({"verdict": "prep-pass", "writer": "A", "errors": []}, str(out))
            except m.ReportPublicationError as exc:
                a_exc = exc
            thread_b.join(15)
        disk = json.loads(out.read_text(encoding="utf-8"))
        leftovers = [p.name for p in pathlib.Path(d).iterdir() if p.name != "rep.json"]
        return (
            a_exc is not None and a_exc.retraction["ok"] is True and a_exc.retraction["replaced"] is True
            and during_a == [False] and b_done.is_set() and "exc" not in b_res
            and b_res.get("meta", {}).get("committed") is True
            and disk.get("writer") == "B" and disk["verdict"] == "prep-pass" and leftovers == []
        )


def _k_r5_p1_8_retraction_never_touches_foreign_report(m: types.ModuleType) -> bool:
    """A writer that bypasses the lock replaces the report before A's retraction: A leaves it untouched."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        out = pathlib.Path(d) / "rep.json"
        foreign = pathlib.Path(d) / "foreign.json"
        real_fsync = os.fsync
        fired: list[int] = []

        def fsync(fd: int) -> None:
            if stat.S_ISDIR(os.fstat(fd).st_mode) and not fired:
                fired.append(fd)
                foreign.write_text('{"verdict": "pass", "writer": "B"}\n', encoding="utf-8")
                os.rename(foreign, out)
                raise OSError(errno.EIO, "injected directory writeback error")
            real_fsync(fd)

        with mock.patch.object(os, "fsync", fsync):
            try:
                m.write_report({"verdict": "prep-pass", "writer": "A", "errors": []}, str(out))
                return False
            except m.ReportPublicationError as exc:
                r, msg = exc.retraction, str(exc)
        disk = json.loads(out.read_text(encoding="utf-8"))
        return (r["ok"] is False and r["foreign"] is True and not r["replaced"] and not r["unlinked"]
                and disk == {"verdict": "pass", "writer": "B"} and "RETRACTION FAILED" in msg)


class _BrokenStderr:
    """stderr whose every write fails (EPIPE), recording what the destination showed at that moment."""

    def __init__(self, dest: pathlib.Path) -> None:
        self.dest = dest
        self.seen: list[str] = []

    def _record(self) -> None:
        try:
            self.seen.append(json.loads(self.dest.read_text(encoding="utf-8")).get("verdict", "?"))
        except FileNotFoundError:
            self.seen.append("absent")
        except (OSError, ValueError):
            self.seen.append("unreadable")

    def write(self, _text: str) -> int:
        self._record()
        raise OSError(errno.EPIPE, "Broken pipe (injected closed stderr)")

    def flush(self) -> None:
        raise OSError(errno.EPIPE, "Broken pipe (injected closed stderr)")


def _k_r5_p1_9_retraction_before_diagnostics(m: types.ModuleType) -> bool:
    """Absorbed SIGTERM + closed stderr + dir-fsync EIO: the retraction still runs and completes first."""
    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        out = pathlib.Path(d) / "rep.json"
        real_replace, real_fsync = os.replace, os.fsync
        st = {"committed": 0, "dir_fsyncs": 0}

        def replace(src: Any, dst: Any, *a: Any, **kw: Any) -> None:
            real_replace(src, dst, *a, **kw)
            if str(dst) == "rep.json" and not st["committed"]:
                st["committed"] += 1
                os.kill(os.getpid(), signal.SIGTERM)  # absorbed (after the commit point)

        def fsync(fd: int) -> None:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                st["dir_fsyncs"] += 1
                if st["dir_fsyncs"] == 1:
                    raise OSError(errno.EIO, "injected directory writeback error")
            real_fsync(fd)

        broken = _BrokenStderr(out)
        # Keep stderr broken for EVERY diagnostic (no R6 /dev/null swap) so each write records
        # what the report showed at that moment: the strictest ordering check.
        with mock.patch.object(os, "replace", replace), mock.patch.object(os, "fsync", fsync), \
                mock.patch.object(m, "_neutralize_stderr", lambda: None), \
                contextlib.redirect_stderr(broken):  # type: ignore[type-var]
            try:
                rc, rep = _run_main(m, d, FakeDeps(FakeApi(), d, harness=m))
            except OSError:
                return False  # a diagnostic write aborted the CLI
        return (
            st["committed"] == 1 and rc == m.EXIT_ERROR and rep is not None and rep["verdict"] == "error"
            and bool(rep.get("report_publication_error")) and len(broken.seen) >= 2
            and "prep-pass" not in broken.seen
        )


def _k_r5_p1_10_new_ancestors_fsynced(m: types.ModuleType) -> bool:
    """Every newly created report ancestor AND its pre-existing parent are fsynced before the commit."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        root = pathlib.Path(d)
        real_fsync, real_replace = os.fsync, os.replace
        events: list[tuple[str, int]] = []

        def fsync(fd: int) -> None:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                events.append(("fsync", st.st_ino))
            real_fsync(fd)

        def replace(*a: Any, **kw: Any) -> None:
            events.append(("replace", 0))
            real_replace(*a, **kw)

        with mock.patch.object(os, "fsync", fsync), mock.patch.object(os, "replace", replace):
            meta = m.write_report({"verdict": "prep-pass", "errors": []}, str(root / "n1" / "n2" / "rep.json"))
        inos = [os.stat(p).st_ino for p in (root, root / "n1", root / "n1" / "n2")]
        before = {ino for ev, ino in events[:events.index(("replace", 0))] if ev == "fsync"}
        return (set(inos) <= before and meta["created_dirs"] == [str(root / "n1"), str(root / "n1" / "n2")]
                and json.loads((root / "n1" / "n2" / "rep.json").read_text(encoding="utf-8"))["verdict"] == "prep-pass")


def _k_r5_p1_10_new_ancestor_symlink_refused(m: types.ModuleType) -> bool:
    """A missing ancestor raced into a symlink is refused (never followed)."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        root = pathlib.Path(d)
        elsewhere = root / "elsewhere"
        elsewhere.mkdir()
        real_mkdir = os.mkdir

        def mkdir(path: Any, mode: int = 0o777, *, dir_fd: Any = None) -> None:
            if str(path) == "n1" and dir_fd is not None:
                os.symlink(str(elsewhere), "n1", dir_fd=dir_fd)
                raise FileExistsError(errno.EEXIST, "raced")
            real_mkdir(path, mode, dir_fd=dir_fd)

        with mock.patch.object(os, "mkdir", mkdir):
            try:
                m.write_report({"verdict": "prep-pass", "errors": []}, str(root / "n1" / "rep.json"))
                return False
            except OSError:
                pass
        return list(elsewhere.iterdir()) == []


def _k_r5_p2_sigterm_after_workdir_creation(m: types.ModuleType) -> bool:
    """SIGTERM right after the work dir is created: it is registered and removed by teardown."""
    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        base = pathlib.Path(d) / "wb"
        base.mkdir()

        class D(FakeDeps):
            def make_workdir(self, cfg: Any) -> Any:
                pin = super().make_workdir(cfg)
                os.kill(os.getpid(), signal.SIGTERM)
                return pin

        rc, rep = _run_main(m, d, D(FakeApi(), str(base), harness=m))
        steps = {s["name"]: s for s in (rep or {}).get("teardown", {}).get("steps", [])}
        rm = steps.get("remove work dir", {})
        return (
            rep is not None and rc == 128 + signal.SIGTERM and rep.get("interrupted") is True
            and list(base.iterdir()) == [] and rm.get("removed") is True and rm.get("note") != "never created"
            and str(rm.get("path", "")).startswith(str(base))
        )


# Astra R6 P1-1..P1-5 killers

_R6_SEAL_ATTRS = ("F_ADD_SEALS", "F_GET_SEALS", "F_SEAL_SEAL", "F_SEAL_SHRINK", "F_SEAL_GROW", "F_SEAL_WRITE")


@contextlib.contextmanager
def _fcntl_like_py312() -> Any:
    """Temporarily strip the seal constants CPython 3.12's `fcntl` does not export."""
    saved = {a: getattr(fcntl, a) for a in _R6_SEAL_ATTRS if hasattr(fcntl, a)}
    for a in saved:
        delattr(fcntl, a)
    try:
        yield
    finally:
        for a, v in saved.items():
            setattr(fcntl, a, v)


def _k_r6_p1_1_seals_without_fcntl_constants(m: types.ModuleType) -> bool:
    """Re-import `m`'s source with no fcntl seal constants (CPython 3.12): both memfds still seal + verify."""
    src = getattr(m, "_rk_variant_src", None) or MOD_PATH.read_text(encoding="utf-8")
    name = f"ksm_r6_py312_{id(m)}"
    with _fcntl_like_py312():
        if hasattr(fcntl, "F_ADD_SEALS"):
            return False
        variant = types.ModuleType(name)
        variant.__file__ = str(MOD_PATH)
        sys.modules[name] = variant
        try:
            exec(compile(src, str(MOD_PATH), "exec"), variant.__dict__)  # noqa: S102 - our own source
            pf = variant.materialize_pinned_kubeconfig(PLAIN_INFO)
            try:
                pf.verify()
                kc_ok = fcntl.fcntl(pf.fd, 1034) & _SEALS_NEED == _SEALS_NEED
            finally:
                pf.close()
            with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
                binp, sha = _r6_fake_bin(pathlib.Path(d))
                exe = variant.seal_verified_executable(binp, sha)
                try:
                    exe.verify()
                    exe_ok = fcntl.fcntl(exe.fd, 1034) & _SEALS_NEED == _SEALS_NEED
                finally:
                    exe.close()
        except (AttributeError, OSError, variant.__dict__.get("GateError", RuntimeError)):
            return False  # what CPython 3.12 hit: missing fcntl constant / sealing refused
        finally:
            sys.modules.pop(name, None)
    return kc_ok and exe_ok


def _r6_ns_api(child_uid: str) -> tuple["FakeApi", dict[str, Any]]:
    api = FakeApi()
    ns_obj = api._put(("namespaces", None, "ksm-ns"), {"metadata": {"name": "ksm-ns"}})
    api._put(("configmaps", "ksm-ns", "cm"), {"metadata": {"name": "cm", "uid": child_uid}})
    return api, ns_obj


def _k_r6_p1_2_delete_phase_uid_replaced_preserves_ns(m: types.ModuleType) -> bool:
    """Delete phase sees `uid_replaced`: the namespace is preserved BEFORE untracking, so teardown never cascades."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api, ns_obj = _r6_ns_api("foreign-uid")  # another client recreated our ConfigMap
        st = m.RunState(api=api, owned=False)
        st.created = [m.CreatedObject("namespaces", "ksm-ns", None, ns_obj["metadata"]["uid"]),
                      m.CreatedObject("configmaps", "cm", "ksm-ns", "our-uid")]
        deps = FakeDeps(api, d, harness=m)
        m._delete(api, deps, fast_cfg(owned=False), st, m.SeedObject("configmaps", "cm", "ksm-ns", {}))
        untracked = [c.resource for c in st.created] == ["namespaces"]
        preserved = "ksm-ns" in st.preserved_namespaces
        out = m.teardown(fast_cfg(owned=False), deps, st)
        steps = {s["name"]: s for s in out["steps"]}
        return (
            untracked and preserved and not out["ok"]
            and steps["delete namespaces/ksm-ns"].get("preserved") is True
            and ("configmaps", "ksm-ns", "cm") in api.store and ("namespaces", None, "ksm-ns") in api.store
            and ("DELETE", "/api/v1/namespaces/ksm-ns") not in api.calls
        )


def _k_r6_p1_2_unconfirmed_child_preserves_ns(m: types.ModuleType) -> bool:
    """Teardown cannot confirm a namespaced child's deletion (409 forever / transport error): no namespace DELETE."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        results = []
        for mode in ("409", "error"):
            api, ns_obj = _r6_ns_api("our-uid")
            if mode == "409":
                api.delete_409_same_uid_count = {"configmaps": 10 ** 6}
            else:
                def hook(method: str, path: str, _b: Any, _a: Any) -> None:
                    if method == "DELETE" and "/configmaps/" in path:
                        raise ConnectionResetError("injected: delete outcome unknown")
                api.on_before_request = hook
            st = m.RunState(api=api, owned=False)
            st.created = [m.CreatedObject("namespaces", "ksm-ns", None, ns_obj["metadata"]["uid"]),
                          m.CreatedObject("configmaps", "cm", "ksm-ns", "our-uid")]
            out = m.teardown(fast_cfg(owned=False), FakeDeps(api, d, harness=m), st)
            steps = {s["name"]: s for s in out["steps"]}
            results.append(
                not out["ok"] and steps["delete configmaps/cm"]["ok"] is False
                and steps["delete namespaces/ksm-ns"].get("preserved") is True
                and ("namespaces", None, "ksm-ns") in api.store
                and ("DELETE", "/api/v1/namespaces/ksm-ns") not in api.calls
                and out.get("preserved_namespaces", [{}])[0].get("namespace") == "ksm-ns"
            )
        return all(results)


class _R6MalformedChildApi:
    """FakeApi whose GET of the namespaced child answers a malformed metadata.uid (ownership unknown)."""

    def __init__(self, inner: "FakeApi") -> None:
        self.inner = inner
        self.calls = inner.calls

    def request(self, method: str, path: str, body: Any = None, **kw: Any) -> tuple[int, Any]:
        if method == "GET" and path.endswith("/configmaps/cm"):
            self.inner.calls.append((method, path))
            return 200, {"metadata": {"name": "cm", "uid": 12345}}
        if method == "DELETE" and path.endswith("/configmaps/cm"):
            self.inner.calls.append((method, path))
            return 200, {}
        return self.inner.request(method, path, body, **kw)


def _k_r6_p1_2_malformed_child_uid_preserves_ns(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        inner, ns_obj = _r6_ns_api("our-uid")
        api = _R6MalformedChildApi(inner)
        st = m.RunState(api=api, owned=False)
        st.created = [m.CreatedObject("namespaces", "ksm-ns", None, ns_obj["metadata"]["uid"]),
                      m.CreatedObject("configmaps", "cm", "ksm-ns", "our-uid")]
        out = m.teardown(fast_cfg(owned=False), FakeDeps(inner, d, harness=m), st)
        steps = {s["name"]: s for s in out["steps"]}
        return (
            not out["ok"] and steps["delete configmaps/cm"].get("protocol_error") is True
            and steps["delete namespaces/ksm-ns"].get("preserved") is True
            and ("namespaces", None, "ksm-ns") in inner.store
            and ("DELETE", "/api/v1/namespaces/ksm-ns") not in inner.calls
        )


_R6_SECRET = "supersecret"
_R6_LEAKY_LINES = (
    f"    server:https://user:{_R6_SECRET}@host\n",              # missing space after `server:`
    f"    server: https://h\n    token: a: {_R6_SECRET}\n",       # nested value
    f"    server: https://h\n    token: 'x' {_R6_SECRET}\n",      # text after a quoted scalar
    f"    server: [https://user:{_R6_SECRET}@host]\n",           # flow collection
    f"    server: https://h\n    {_R6_SECRET} : x\n",            # whitespace before ':'
    f"    server: https://h\n    &{_R6_SECRET}: x\n",            # unsupported mapping key
    f"    server: https://h\n    {_R6_SECRET}: a\n    {_R6_SECRET}: b\n",  # duplicate key
)


def _k_r6_p1_3_yaml_errors_never_echo_text(m: types.ModuleType) -> bool:
    for cluster in _R6_LEAKY_LINES:
        try:
            m.parse_kubeconfig_text(kc_doc(cluster=cluster), pathlib.Path("."))
            return False
        except m.GateError as exc:
            if _R6_SECRET in str(exc) or "user:" in str(exc) or "kubeconfig line" not in str(exc):
                return False
    return True


def _k_r6_p1_3_cli_never_leaks(m: types.ModuleType) -> bool:
    """`server:https://user:supersecret@host`: the CLI's stderr and JSON report never carry the secret."""
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        kc = pathlib.Path(d) / "kubeconfig"
        kc.write_text(kc_doc(cluster=f"    server:https://user:{_R6_SECRET}@host\n"), encoding="utf-8")
        out = pathlib.Path(d) / "rep.json"

        class D(FakeDeps):
            def connect(self, kubeconfig: pathlib.Path, workdir: Any, cfg: Any) -> Any:
                return m.RealDeps.connect(self, kubeconfig, workdir, cfg)  # type: ignore[arg-type]

        err = io.StringIO()
        with _noop_sigterm(), contextlib.redirect_stderr(err):
            rc = m.main(["--kubeconfig", str(kc), "--report-out", str(out), "--startup-timeout", "5",
                         "--sync-timeout", "5", "--converge-timeout", "5"], D(FakeApi(), d, harness=m))
        text = out.read_text(encoding="utf-8")
        rep = json.loads(text)
        return (
            rc != 0 and rep["verdict"] == "error" and "kubeconfig line" in err.getvalue()
            and _R6_SECRET not in err.getvalue() and _R6_SECRET not in text
        )


def _k_r6_p1_4_broken_stderr_neutralized(m: types.ModuleType) -> bool:
    """After an EPIPE in `log()`, the stuck bytes flush harmlessly (fd -> /dev/null) and sys.stderr is swapped."""
    r, w = os.pipe()
    os.close(r)
    broken = io.TextIOWrapper(io.BufferedWriter(io.FileIO(w, "w", closefd=True)), encoding="utf-8")
    replacement: Any = None
    try:
        with contextlib.redirect_stderr(broken):
            m.log("diagnostic that hits a closed pipe")
            replacement = sys.stderr
            m.log("second line: must not raise either")
        try:
            broken.flush()  # what CPython's exit-time flush does: must now succeed
            flushed = True
        except OSError:
            flushed = False
        return flushed and replacement is not broken and replacement is not None
    finally:
        with contextlib.suppress(OSError, ValueError):
            broken.close()
        if replacement is not None and replacement is not broken:
            with contextlib.suppress(OSError, ValueError):
                replacement.close()


def _exec_memfds() -> int:
    n = 0
    for fd in os.listdir("/proc/self/fd"):
        with contextlib.suppress(OSError):
            if os.readlink(f"/proc/self/fd/{fd}").startswith("/memfd:" + mod.KSM_EXEC_MEMFD_NAME):
                n += 1
    return n


def _k_r6_p1_5_acquisition_cancellable(m: types.ModuleType) -> bool:
    """SIGTERM while the binary is being acquired raises THERE (not after the pull / copy / hash)."""
    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        base = pathlib.Path(d) / "wb"
        base.mkdir()
        progress: list[str] = []

        class D(FakeDeps):
            def ensure_ksm_binary(self, cfg: Any, versions: Any, workdir: Any, **kw: Any) -> Any:
                progress.append("pull started")
                os.kill(os.getpid(), signal.SIGTERM)
                progress.append("pull continued after SIGTERM")  # a deferred signal lets this run
                return super().ensure_ksm_binary(cfg, versions, workdir, **kw)

        rc, rep = _run_main(m, d, D(FakeApi(), str(base), harness=m))
        return (
            progress == ["pull started"] and rep is not None and rc == 128 + signal.SIGTERM
            and rep.get("interrupted") is True and rep["interrupted_signals"][0]["during"] == "run"
            and list(base.iterdir()) == []
        )


def _r6_fake_bin(tmp: pathlib.Path) -> tuple[pathlib.Path, str]:
    binp = tmp / "kube-state-metrics"
    binp.write_bytes(b"#!/bin/true\n")
    return binp, hashlib.sha256(binp.read_bytes()).hexdigest()


@contextlib.contextmanager
def _sigterm_inside_seal(m: types.ModuleType) -> Any:
    """SIGTERM delivered right after the exec memfd exists (mid seal step)."""
    real = m._sealed_memfd

    def sealed_memfd(name: str, data: bytes, **kw: Any) -> int:
        fd = real(name, data, **kw)
        if name == m.KSM_EXEC_MEMFD_NAME:
            os.kill(os.getpid(), signal.SIGTERM)
        return fd

    with mock.patch.object(m, "_sealed_memfd", sealed_memfd):
        yield


def _k_r6_p1_5_seal_deferred_no_leak(m: types.ModuleType) -> bool:
    """SIGTERM mid-seal: deferred to the end of the step; registered FD survives, unregistered one is closed."""
    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        binp, sha = _r6_fake_bin(pathlib.Path(d))
        before = _exec_memfds()
        got: list[str] = []
        registered: list[Any] = []
        for hook in (None, registered.append):
            with m._install_signal_handlers(), _sigterm_inside_seal(m):
                try:
                    with m._cancellable():
                        m.seal_verified_executable(binp, sha, on_sealed=hook)
                        got.append("returned")
                except m.InterruptedBySignal:
                    got.append("raised")
            got.append(f"memfds+{_exec_memfds() - before}")
        ok_reg = len(registered) == 1 and isinstance(registered[0], m.SealedExecutable) and registered[0].fd >= 0
        for s in registered:
            s.close()
        return got == ["raised", "memfds+0", "raised", "memfds+1"] and ok_reg and _exec_memfds() == before


def _k_r6_p1_5_real_deps_registers(m: types.ModuleType) -> bool:
    """RealDeps: SIGTERM mid-seal -> the memfd is in teardown state (via on_sealed) before the signal is raised."""
    with _noop_sigterm(), tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        tmp = pathlib.Path(d)
        binp, sha = _r6_fake_bin(tmp)
        plat = m.host_platform()
        pin = {**PIN, "platforms": {plat: {"binary_sha256": sha}}}
        cfg = fast_cfg(owned=False, ksm_bin=str(binp), cache_dir=str(tmp / "cache"), offline=True)
        wd = tmp / "wd"
        wd.mkdir()
        st = m.RunState()
        raised = False
        before = _exec_memfds()
        with m._install_signal_handlers(), _sigterm_inside_seal(m):
            try:
                with m._cancellable():
                    m.RealDeps().ensure_ksm_binary(cfg, {**VERSIONS, "kube-state-metrics": pin}, wd,
                                                   on_sealed=lambda s: setattr(st, "ksm_executable", s))
            except m.InterruptedBySignal:
                raised = True
        held = isinstance(st.ksm_executable, m.SealedExecutable) and _exec_memfds() == before + 1
        if isinstance(st.ksm_executable, m.SealedMemfd):
            st.ksm_executable.close()
        return raised and held and _exec_memfds() == before


MUTANTS: tuple[tuple[str, tuple[tuple[str, str], ...], Callable[[types.ModuleType], bool]], ...] = (
    ("list/watch error threshold 0 -> 1", (("            if bad != 0:", "            if bad > 1:"),), _k_list_error),
    ("errors on unexpected resources ignored",
     (("    for resource, c in sorted(counters.items()):",
       "    for resource, c in sorted(i for i in counters.items() if i[0] in expected_types.values()):"),),
     _k_unexpected_resource_error),
    ("unknown result label accepted", (('if resource is None or result not in ("success", "error"):',
                                        'if resource is None or result not in ("success", "error", "timeout"):'),),
     _k_unknown_result),
    ("watch success not required", (('        if not c["watch_success"] >= 1:', "        if False:"),),
     _k_missing_watch),
    ("identity check disabled", (("        if got != want:\n            raise TargetRefusedError",
                                  "        if False:\n            raise TargetRefusedError"),), _k_identity),
    ("forbidden ksm flags allowed", (("        if flag in FORBIDDEN_KSM_FLAGS:", "        if flag in ():"),),
     _k_forbidden_flag),
    ("expected values ignored", (("elif exp.value is not None and not any(", "elif False and not any("),),
     _k_value_check),
    ("deleted families never checked",
     (('[f"still present {e.describe()}" for e in expectations if expo.find(e.family, e.labels)]',
       '[f"still present {e.describe()}" for e in expectations if not expo.find(e.family, e.labels)]'),),
     _k_absent_check),
    ("label escape \\n decoded wrongly", (('_ESCAPES = {"n": "\\n",', '_ESCAPES = {"n": "n",'),), _k_escape),
    ("lowercase nan accepted", (('    if not _NUMBER_RE.fullmatch(token):', '    if not re.fullmatch(r"\\S+", token):'),),
     _k_bad_value),
    ("work dir guard removed",
     (("    if not path.name.startswith(WORKDIR_PREFIX) or path.parent != target.parent_path:", "    if False:"),),
     _k_workdir_guard),
    ("collector coverage check removed", (("    if missing:\n        raise GateError(f\"seed plan does not cover",
                                           "    if False:\n        raise GateError(f\"seed plan does not cover"),),
     _k_coverage),
    ("dirty teardown ignored",
     (('                if report["verdict"] in (VERDICT_PASS, VERDICT_PREP_PASS):\n                    report["verdict"] = "fail"',
       '                if False:\n                    report["verdict"] = "fail"'),),
     _k_dirty_teardown),
    ("no fail-fast on telemetry errors while polling", (('                if tele["errors"]:', "                if False:"),),
     _k_fail_fast),
    ("relist instance not compared", (('        _poll(deps, cfg, both, "comparing listed objects (mutated values)"',
                                       '        both = [ksm_watch]\n        _poll(deps, cfg, both, "comparing listed objects (mutated values)"'),),
     _k_relist_checked),
    ("mutation result not awaited", (("                current[mut.expect.key] = mut.expect\n                _poll(",
                                      "                current[mut.expect.key] = mut.expect\n                0 and _poll("),),
     _k_mutation_observed),
    ("identity verified after seeding", (('        report["target"]["identity"] = verify_rustkube_identity(data, versions["rustkube_identity"])',
                                          '        api.request("POST", "/api/v1/namespaces", {"metadata": {"name": "early"}})\n'
                                          '        report["target"]["identity"] = verify_rustkube_identity(data, versions["rustkube_identity"])'),),
     _k_identity_before_writes),
    ("kubeconfig-mode cleanup skipped", (("    if state.created and api_usable and not state.owned:",
                                          "    if state.created and api_usable and state.owned:"),), _k_cleanup_uid),
    ("SIGTERM skipped", (("        os.killpg(proc.pid, signal.SIGTERM)", "        pass"),), _k_sigterm_first),
    # Astra R1 P1-1..P1-15 mutation kills
    ("P1-1: prep run emits gate pass",
     (('        report["verdict"] = VERDICT_PREP_PASS\n        report["counts_for_gate"] = False',
       '        report["verdict"] = VERDICT_PASS\n        report["counts_for_gate"] = True'),),
     _k_p1_1_prep_verdict),
    ("P1-2: mutated ConfigMap exact RV not retained for relist",
     (("                current[rv_exp.key] = rv_exp", "                pass"),),
     _k_p1_2_relist_exact_rv),
    ("P1-3: delete absence and presence checked on separate scrapes",
     (('        _poll(\n            deps,\n            cfg,\n            both,\n            "waiting for deleted objects to leave /metrics while surviving objects remain",\n            cfg.converge_timeout,\n            _snapshot_probe(present=list(current.values()), absent=gone),\n            expected_types,\n        )',
       '        _poll(deps, cfg, both, "absent", cfg.converge_timeout, _expect_probe(gone, absent=True), expected_types)\n'
       '        _poll(deps, cfg, both, "present", cfg.converge_timeout, _expect_probe(list(current.values())), expected_types)'),),
     _k_p1_3_same_snapshot_delete),
    ("live ResourceQuota status.used.pods not compared",
     (('        return unmet_expectations(_scrape(ksm, "metrics"), [Expectation(obj.resource, "kube_resourcequota", labels, live)])',
       '        return []'),),
     _k_live_quota_used),
    ("P1-4: ResourceQuota /status subresource update skipped",
     (("    if obj.status_body is not None:", "    if False:"),),
     _k_p1_4_resourcequota_status),
    ("P1-5: KSM log scan truncated and read errors swallowed",
     (('def scan_ksm_log_file(path: pathlib.Path, limit: int = 20) -> list[str]:\n'
       '    """Stream the entire KSM log from byte 0; never truncate and never swallow I/O errors."""\n'
       '    try:\n'
       '        with open(path, "r", encoding="utf-8", errors="replace") as fh:\n'
       '            return scan_ksm_log_lines(fh, limit=limit)\n'
       '    except OSError as exc:\n'
       '        raise VerificationError(f"cannot read kube-state-metrics log {path}: {exc}") from exc',
       'def scan_ksm_log_file(path: pathlib.Path, limit: int = 20) -> list[str]:\n'
       '    return scan_ksm_log(read_tail(path), limit=limit)'),),
     _k_p1_5_full_log_no_swallow),
    ("P1-6: kubeconfig server URL path prefix dropped",
     (("            conn.request(method, self.full_path(path), body=payload, headers=headers)",
       "            conn.request(method, path, body=payload, headers=headers)"),),
     _k_p1_6_url_prefix),
    ("P1-7a: shared-mode mutation UID check disabled",
     (('    if cur_uid != rec.uid:\n        raise VerificationError(\n            f"{mut.name}: refusing to mutate',
       '    if False:\n        raise VerificationError(\n            f"{mut.name}: refusing to mutate'),),
     _k_p1_7_csr_uid_guard),
    ("P1-7b: shared-mode merge-patch omits resourceVersion",
     (('        patch_meta["uid"] = rec.uid\n        patch_meta["resourceVersion"] = cur_rv',
       '        patch_meta["uid"] = rec.uid'),),
     _k_p1_7_patch_rv_guard),
    ("P1-8: policy binding omits run namespaceSelector",
     (('                    "policyName": f"{p}-vap",\n                    "validationActions": ["Deny"],\n                    "matchResources": {"namespaceSelector": run_ns_selector},',
       '                    "policyName": f"{p}-vap",\n                    "validationActions": ["Deny"],'),),
     _k_p1_8_admission_ns_selector),
    ("P1-9: create intent not recorded before POST",
     (("    state.pending_creates.append(intent)", "    pass"),),
     _k_p1_9_create_intent_reconcile),
    ("P1-10a: HTTP 202 on DELETE treated as immediately gone",
     (("        if _ok(status):\n            while True:",
       '        if _ok(status):\n            return {"ok": True, "status": status}\n            while True:'),),
     _k_p1_10_delete_202_poll),
    ("P1-10b: HTTP 409 on DELETE treated as foreign without inspecting UID",
     (("        if status == 409:\n            gstatus, gdata = api.request(\"GET\", path)",
       '        if status == 409:\n            return {"ok": True, "status": 409}\n            gstatus, gdata = api.request("GET", path)'),),
     _k_p1_10_delete_409_uid),
    ("P1-11a: SIGTERM/SIGINT signal handlers disabled",
     (("    signal.signal(signal.SIGTERM, _signal_handler)\n    signal.signal(signal.SIGINT, _signal_handler)",
       "    pass"),),
     _k_p1_11_signal_handler),
    ("P1-11b: KSM handle not registered immediately on Popen",
     (("            if on_spawn is not None:\n                on_spawn(ksm)\n                registered = True",
       "            pass"),),
     _k_p1_11_on_spawn),
    ("P1-12a: already-crashed server before SIGTERM ignored",
     (("            if not alive_before_stop:", "            if False:"),),
     _k_p1_12_already_crashed),
    ("P1-12b: forced SIGKILL allowed as clean shutdown",
     (('    if out["signal"] == "SIGKILL":\n        out["ok"] = not require_graceful',
       '    if out["signal"] == "SIGKILL":\n        out["ok"] = True'),),
     _k_p1_12_sigkill_fails),
    ("P1-12c: workdir removed even when process stop failed",
     (("    elif any_proc_stop_failed and state.workdir_pin is not None:", "    elif False:"),),
     _k_p1_12_keep_workdir_on_stop_fail),
    ("P1-13: cache hit returned directly without private run-owned copy",
     (('                run_copy, _ = stage_verified_binary(\n                    cached, want, run_dir, name=pin["binary_member"], follow_src_symlink=False\n                )\n                return run_copy, {**info, "source": "cache", "path": str(run_copy), "cache_path": str(cached)}',
       '                return cached, {**info, "source": "cache", "path": str(cached), "cache_path": str(cached)}'),),
     _k_p1_13_run_owned_copy),
    ("P1-14: write_report accepts symlink destination",
     (("        st = os.lstat(name, dir_fd=dfd)", "        raise FileNotFoundError(name)"),),
     _k_p1_14_report_refuses_symlink),
    ("P1-15a: pinned workdir dev/ino check disabled",
     (("    if (st.st_dev, st.st_ino) != (target.dev, target.ino):", "    if False:"),),
     _k_p1_15_pinned_inode),
    ("P1-15b: /proc/self/mounts check before rmtree disabled",
     (("        if has_mount_under(path, mounts_path=mounts_path):", "        if False:"),),
     _k_p1_15_mounts_check),
    # Astra R2 P1-1..P1-6 mutation kills
    ("R2 P1-1: teardown waits on the bound PV before deleting its claim (cluster-scoped first)",
     (("    return namespaced + namespaces + cluster",
       "    return [c for c in reversed(created) if c.namespace is None]"),),
     _k_r2_p1_1_claim_before_volume),
    ("R2 P1-1b: namespace deleted after cluster-scoped volumes",
     (("    return namespaced + namespaces + cluster", "    return cluster + namespaced + namespaces"),),
     _k_r2_p1_1_claim_before_volume),
    ("R2 P1-2a: first 404 after an ambiguous POST drops the create intent",
     (("    if status == 404:\n        return {\"ok\": False, \"status\": 404, \"outcome\": \"absent_unproven\",",
       "    if status == 404:\n        state.pending_creates.remove(intent)\n"
       "        return {\"ok\": True, \"status\": 404, \"outcome\": \"foreign_object_left_alone\","),),
     _k_r2_p1_2_late_commit),
    ("R2 P1-2b: teardown checks an ambiguous create only once",
     (("        if now >= deadline:\n            return {\n                \"ok\": False,\n                \"outcome\": \"unresolved\",",
       "        if True:\n            return {\n                \"ok\": False,\n                \"outcome\": \"unresolved\","),),
     _k_r2_p1_2_late_commit),
    ("R2 P1-2c: unresolved ambiguous create reported as clean",
     (("            return {\n                \"ok\": False,\n                \"outcome\": \"unresolved\",",
       "            return {\n                \"ok\": True,\n                \"outcome\": \"unresolved\","),),
     _k_r2_p1_2_unresolved),
    ("R2 P1-3a: path-based shutil.rmtree re-resolves the work dir name",
     (("            _rmtree_contents_fd(wfd, target.dev, wmnt)",
       "            shutil.rmtree(path)\n            return {\"removed\": True, \"ok\": True}"),),
     _replacement_race),
    ("R2 P1-3b: final unlink does not re-verify the pinned dev/ino",
     (("        if (final.st_dev, final.st_ino) != (target.dev, target.ino):", "        if False:"),),
     _replacement_race),
    ("R2 P1-3c: FD removal crosses onto another device (mountpoint)",
     (("            if st.st_dev != dev:", "            if False:"),),
     _k_r2_p1_3_no_cross_device),
    ("R2 P1-4a: leader reaped before the final straggler SIGKILL",
     (("    straggler_kill_error = _kill_group_stragglers(proc.pid)\n    rc = _reap_leader(proc)\n",
       "    rc = _reap_leader(proc)\n    straggler_kill_error = _kill_group_stragglers(proc.pid)\n"),),
     _k_r2_p1_4_normal_path),
    ("R2 P1-4b: already-exited leader reaped before its group is killed",
     (("        zombie_kill_error = _kill_group_stragglers(proc.pid)\n        rc = _reap_leader(proc)",
       "        rc = _reap_leader(proc)\n        zombie_kill_error = _kill_group_stragglers(proc.pid)"),),
     _k_r2_p1_4_exited_path),
    ("R2 P1-4c: group of a leader reaped elsewhere still signalled",
     (("    if initial == LEADER_LOST:", "    if False:"),),
     _k_r2_p1_4_reaped_never_signalled),
    ("R2 P1-4d: KSM liveness check reaps the group leader",
     (("        return not _peek_leader(self.proc)[0]", "        return self.proc.poll() is None"),),
     _k_r2_p1_4_alive_does_not_reap),
    ("R2 P1-5a: signal deferred during teardown is dropped",
     (("                apply_interrupt(report, sig, \"teardown\")", "                pass"),),
     _k_p1_5_teardown_signal),
    ("R2 P1-5b: deferred teardown signal discarded before the final verdict",
     (("            sig = _take_pending_signal()\n            if sig is not None:\n                apply_interrupt(report, sig, \"teardown\")",
       "            _take_pending_signal()\n            sig = _take_pending_signal()\n            if sig is not None:\n"
       "                apply_interrupt(report, sig, \"teardown\")"),),
     _k_p1_5_teardown_signal),
    ("R2 P1-5c: interrupted run exits with its verdict code instead of 128+signum",
     (("    if report.get(\"interrupted\"):\n        return int(", "    if False:\n        return int("),),
     _k_p1_5_teardown_signal),
    ("R2 P1-6a: relist KSM reopens the original kubeconfig",
     (("ksm_relist = deps.start_ksm(binary, kubeconfig_for_ksm,", "ksm_relist = deps.start_ksm(binary, kubeconfig,"),),
     _k_r2_p1_6_pinned_for_both),
    ("R2 P1-6b: watch KSM reopens the original kubeconfig",
     (("ksm_watch = deps.start_ksm(binary, kubeconfig_for_ksm,", "ksm_watch = deps.start_ksm(binary, kubeconfig,"),),
     _k_r2_p1_6_pinned_for_both),
    ("R2 P1-6c: kubeconfig proxy-url / exec / impersonation accepted",
     (("    if unsupported:\n        raise GateError(", "    if False:\n        raise GateError("),),
     _k_r2_p1_6_proxy_url_refused),
    ("R2 P1-6d: proxy env vars passed through to client-go",
     (("    return {k: v for k, v in environ.items() if k.upper() not in KSM_STRIPPED_ENV}",
       "    return {k: v for k, v in environ.items() if k != \"KUBECONFIG\"}"),),
     _k_r2_p1_6_env_proxy_stripped),
    # Astra R3 P1-1..P1-8 mutation kills
    ("R3 P1-1a: subdirectory mount ID never compared (same-device bind mount descended)",
     (("                if _fd_mount_id(sub) != mnt_id:", "                if False:"),),
     _k_r3_p1_1_bind_mount_not_descended),
    ("R3 P1-1b: unreadable work dir mount ID fails open",
     (("            return refuse(f\"refusing to remove {path}: cannot read its mount ID ({exc})\")",
       "            wmnt = -1"),),
     _k_r3_p1_1_mount_id_fail_closed),
    ("R3 P1-1c: fdinfo without mnt_id treated as mount 0",
     (("    raise OSError(errno.ENOTSUP, f\"no mnt_id for fd {fd} in {FDINFO_DIR}\")", "    return 0"),),
     _k_r3_p1_1_fdinfo_without_mnt_id),
    ("R3 P1-2a: final rmdir success not proven by st_nlink == 0 on the pinned FD",
     (("        if os.fstat(wfd).st_nlink != 0:", "        if False:"),),
     _k_r3_p1_2_final_rmdir_swap),
    ("R3 P1-2b: child rmdir success not proven by st_nlink == 0 on the child FD",
     (("                if os.fstat(sub).st_nlink != 0:", "                if False:"),),
     _k_r3_p1_2_child_rmdir_swap),
    ("R3 P1-3a: TLS credentials written through the work dir pathname",
     (("            fd = os.open(name, flags, 0o600, dir_fd=dfd)\n            made.append",
       "            fd = os.open(str(target.path / name), flags, 0o600)\n            made.append"),),
     _k_r3_p1_3_tls_via_pinned_fd),
    ("R3 P1-3f: CSR seed private key written through the work dir pathname",
     (("        keyout = os.devnull", "        keyout = str(workdir / \"csr.key\")"),),
     _k_r3_p1_3_csr_key_not_written),
    ("R3 P1-3b: KSM re-resolves a kubeconfig pathname instead of the sealed FD",
     (("    argv = build_ksm_argv(binary.proc_path(), kubeconfig.proc_path(), port, tport)",
       "    argv = build_ksm_argv(binary.proc_path(), str(workdir / \"ksm.kubeconfig\"), port, tport)"),),
     _k_r3_p1_3_ksm_reads_pinned_fd),
    ("R3 P1-3c: pinned kubeconfig FD not inherited by KSM",
     (("start_new_session=True, env=env, pass_fds=(kubeconfig.fd, binary.fd))",
       "start_new_session=True, env=env, pass_fds=(binary.fd,))"),),
     _k_r3_p1_3_ksm_reads_pinned_fd),
    ("R3 P1-3d: pinned kubeconfig FD identity not verified at launch",
     (("    kubeconfig.verify()\n    kubeconfig.rewind()\n", "    kubeconfig.rewind()\n"),),
     _k_r3_p1_3_launch_verifies_identity),
    ("R3 P1-4a: ECHILD after SIGTERM treated as an exited (zombie) leader",
     (("    if after_term == LEADER_LOST:\n        return _lost_leader(out, \"after SIGTERM\")",
       "    if after_term == LEADER_LOST:\n        after_term = LEADER_EXITED_UNREAPED"),),
     _k_r3_p1_4_lost_after_sigterm),
    ("R3 P1-4b: ECHILD after SIGKILL still followed by a straggler killpg",
     (("        if after_kill == LEADER_LOST:\n            return _lost_leader(out, \"after SIGKILL\")",
       "        if False:\n            return _lost_leader(out, \"after SIGKILL\")"),),
     _k_r3_p1_4_lost_after_sigkill),
    ("R3 P1-4c: leader wait collapses ECHILD into exited-unreaped (2-state)",
     (("    if proc.returncode is not None or rc is None:\n        return LEADER_LOST",
       "    if proc.returncode is not None:\n        return LEADER_LOST"),),
     _k_r3_p1_4_lost_after_sigterm),
    ("R3 P1-5a: own-label object without metadata.uid treated as foreign",
     (("            return {\"ok\": False, \"status\": status, \"outcome\": \"owned_without_uid\",",
       "            state.pending_creates.remove(intent)\n"
       "            return {\"ok\": True, \"status\": status, \"outcome\": \"foreign_object_left_alone\","),),
     _k_r3_p1_5a_own_label_without_uid),
    ("R3 P1-5b: absence after the settle window certified as never created",
     (("    status, data = api.request(\"GET\", path)\n    if status == 404:\n",
       "    status, data = api.request(\"GET\", path)\n"
       "    if status == 404 and now is not None and settle_s is not None and now >= intent.issued_at + settle_s:\n"
       "        state.pending_creates.remove(intent)\n"
       "        return {\"ok\": True, \"status\": 404, \"outcome\": \"discovered_owned\"}\n"
       "    if status == 404:\n"),),
     _k_r3_p1_5b_absence_never_certified),
    ("R3 P1-6a: teardown signal only overrides pass / prep-pass verdicts",
     (("    report[\"verdict\"] = \"error\"\n    report[\"counts_for_gate\"] = False\n    report[\"errors\"].append(f\"interrupted by",
       "    if report.get(\"verdict\") in (VERDICT_PASS, VERDICT_PREP_PASS):\n        report[\"verdict\"] = \"error\"\n"
       "    report[\"counts_for_gate\"] = False\n    report[\"errors\"].append(f\"interrupted by"),),
     _k_r3_p1_6_signal_overrides_verdict),
    ("R3 P1-6b: report published after the signal handlers are restored",
     (("            if publish is not None:\n                publish(report)\n", ""),
      ("    return report\n\n\ndef _check_report_dest(",
       "    if publish is not None:\n        publish(report)\n    return report\n\n\ndef _check_report_dest(")),
     _k_r3_p1_6_signal_during_publication),
    ("R3 P1-6c: pending signal not re-checked right before os.replace",
     (("                    pending = _take_pending_signal()\n", "                    pending = None\n"),),
     _k_r3_p1_6_signal_during_publication),
    ("R3 P1-6d: signal after the commit rewrites the in-memory verdict (exit code != published report)",
     (("            if late is not None:\n                log(",
       "            if late is not None:\n                apply_interrupt(report, late, \"late\")\n                log("),),
     _k_r3_p1_6_late_signal_absorbed),
    ("R3 P1-6e: CLI restores default handlers after publication (signal gap before exit)",
     (("            if absorb_late:\n", "            if False:\n"),),
     _k_r3_p1_6_absorb_mode),
    ("R3 P1-7a: destination directory not fsynced after os.replace",
     (("                        try:\n                            os.fsync(dfd)\n                        except OSError as exc:\n"
       "                            fsync_error = exc",
       "                        try:\n                            pass\n                        except OSError as exc:\n"
       "                            fsync_error = exc"),),
     _k_r3_p1_7_dir_fsync_propagates),
    ("R3 P1-7b: passing report left on disk after a failed directory fsync",
     (("            retraction = _retract_report(dfd, name, report, why, committed)",
       "            retraction = {\"ok\": False, \"replaced\": False, \"unlinked\": False, \"durable\": False, \"errors\": []}"),),
     _k_r3_p1_7_no_pass_left_on_disk),
    ("R3 P1-8a: YAML flow mappings accepted as plain scalars",
     (("    if plain[:1] in _YAML_PLAIN_FORBIDDEN_START:\n        raise _yaml_error(",
       "    if False:\n        raise _yaml_error("),),
     _k_r3_p1_8_flow_mapping),
    ("R3 P1-8b: duplicate kubeconfig keys accepted",
     (("        if key in out:\n            raise _yaml_error(", "        if False:\n            raise _yaml_error("),),
     _k_r3_p1_8_duplicate_keys),
    ("R3 P1-8c: unsupported keys only checked on the top-level mapping",
     (("    for parent, d in _kc_dicts(doc):\n        found.extend(",
       "    for parent, d in ([(None, doc)] if isinstance(doc, dict) else []):\n        found.extend("),),
     _k_r3_p1_8_nested_keys_checked),
    ("R3 P1-8d: unknown cluster/user/context keys accepted",
     (("        if allowed is not None:\n            found.extend(", "        if False:\n            found.extend("),),
     _k_r3_p1_8_allowlist),
    ("R3 P1-8e: tagged / anchored mapping keys accepted",
     (("            if not key or key[:1] in _YAML_PLAIN_FORBIDDEN_START or key == \"<<\" or key.startswith(\"- \"):",
       "            if not key:"),),
     _k_r3_p1_8_tagged_key),
    # Astra R4 P1-1..P1-9 mutation kills
    ("R4 P1-1a: handler raises outside the cancellable window (teardown / finally: entry not deferred)",
     (("    if _CANCEL_WINDOW and _SIGNAL_DEFER_DEPTH == 0 and not _SIGNAL_RAISED and _PENDING_SIGNAL is not None:",
       "    if _SIGNAL_DEFER_DEPTH == 0 and not _SIGNAL_RAISED and _PENDING_SIGNAL is not None:"),),
     _k_r4_p1_1_signal_inside_teardown_step),
    ("R4 P1-1b: handler raises outside the cancellable window (unit)",
     (("    if _CANCEL_WINDOW and _SIGNAL_DEFER_DEPTH == 0 and not _SIGNAL_RAISED and _PENDING_SIGNAL is not None:",
       "    if _SIGNAL_DEFER_DEPTH == 0 and not _SIGNAL_RAISED and _PENDING_SIGNAL is not None:"),),
     _k_r4_p1_1_deferred_outside_window),
    ("R4 P1-1c: cancellable window left open after the main body",
     (("        _CANCEL_WINDOW = False\n        return False", "        return False"),),
     _k_r4_p1_1_signal_as_window_closes),
    ("R4 P1-1d: signal held back across Popen never raised afterwards",
     (("        _SIGNAL_DEFER_DEPTH -= 1\n    _raise_if_cancellable()\n", "        _SIGNAL_DEFER_DEPTH -= 1\n"),),
     _k_r4_p1_1_deferred_outside_window),
    ("R4 P1-1e: post-publication handler swap not kernel-blocked",
     (("        with _kernel_signals_blocked():\n            if absorb_late:",
       "        if True:\n            if absorb_late:"),),
     _k_r4_p1_1_atomic_exit_transition),
    ("R4 P1-2a: pending-signal check before the destination lstat (old order)",
     (("                    _check_report_dest(dfd, name, dest)\n                    pending = _take_pending_signal()\n"
       "                    sigs = ([pending] if pending is not None else []) + _consume_blocked_signals()\n",
       "                    pending = _take_pending_signal()\n"
       "                    sigs = ([pending] if pending is not None else []) + _consume_blocked_signals()\n"
       "                    _check_report_dest(dfd, name, dest)\n"),),
     _k_r4_p1_2_signal_during_commit_lstat),
    ("R4 P1-2b: kernel-pending signals not consumed before os.replace",
     (("                    sigs = ([pending] if pending is not None else []) + _consume_blocked_signals()\n",
       "                    sigs = [pending] if pending is not None else []\n"),),
     _k_r4_p1_2_signal_during_commit_lstat),
    ("R4 P1-2c: commit section not blocked in the kernel",
     (("                with _kernel_signals_blocked():\n                    _check_report_dest(dfd, name, dest)",
       "                if True:\n                    _check_report_dest(dfd, name, dest)"),),
     _k_r4_p1_2_commit_is_kernel_blocked),
    ("R4 P1-2d: post-commit signals not drained before unblocking",
     (("                        meta[\"absorbed_signals\"] = _consume_blocked_signals()",
       "                        meta[\"absorbed_signals\"] = []"),),
     _k_r4_p1_2_post_commit_signal_drained),
    ("R4 P1-3a: user credentials searched across every users entry",
     (("    user = _kc_named(doc, \"users\", _kc_ref(context, \"user\", f\"context {current!r}\"), \"user\")",
       "    user = {k: v for e in doc.get(\"users\") or [] for k, v in ((e or {}).get(\"user\") or {}).items()}"),),
     _k_r4_p1_3_active_context_only),
    ("R4 P1-3b: cluster taken from the last clusters entry",
     (("    cluster = _kc_named(doc, \"clusters\", _kc_ref(context, \"cluster\", f\"context {current!r}\"), \"cluster\")",
       "    cluster = (doc.get(\"clusters\") or [{}])[-1].get(\"cluster\") or {}"),),
     _k_r4_p1_3_active_context_only),
    ("R4 P1-3c: current-context ignored (first context used)",
     (("    context = _kc_named(doc, \"contexts\", current, \"context\")",
       "    context = (doc.get(\"contexts\") or [{}])[0].get(\"context\") or {}"),),
     _k_r4_p1_3_active_context_only),
    ("R4 P1-3d: ambiguous (duplicate-name) references accepted",
     (("    if len(matches) > 1 or len(set(names)) != len(names):", "    if False:"),),
     _k_r4_p1_3_unresolved_or_ambiguous_refused),
    ("R4 P1-4: whitespace before a mapping key's colon kept in the key",
     (("            if key != key.rstrip(\" \"):", "            if False:"),),
     _k_r4_p1_4_space_before_colon),
    ("R4 P1-5a: memfd not sealed against writes (F_SEAL_WRITE dropped)",
     (("    getattr(fcntl, \"F_SEAL_WRITE\", 0x8) | ", "    "),),
     _k_r4_p1_5_memfd_sealed_against_rewrite),
    ("R4 P1-5b: seals not verified at launch",
     (("        if seals & _MEMFD_REQUIRED_SEALS != _MEMFD_REQUIRED_SEALS:", "        if False:"),),
     _k_r4_p1_5_unsealed_memfd_refused),
    ("R4 P1-5c: staged content digest not verified",
     (("        if len(data) != self.size or hashlib.sha256(data).hexdigest() != self.sha256:", "        if False:"),),
     _k_r4_p1_5_digest_checked),
    ("R4 P1-5d: inherited memfd offset not rewound before a launch",
     (("    kubeconfig.verify()\n    kubeconfig.rewind()\n", "    kubeconfig.verify()\n"),),
     _k_r4_p1_5_watch_and_relist_read_same_rewound),
    ("R4 P1-6a: leader lost before teardown reported stopped",
     (("        out.update(already_exited=True, group_signalled=False, returncode=proc.returncode)",
       "        out.update(already_exited=True, group_signalled=False, returncode=proc.returncode, stopped=True)"),),
     _k_r4_p1_6_lost_before_teardown_not_stopped),
    ("R4 P1-6b: work dir removed after a leader lost before teardown",
     (("        out.update(already_exited=True, group_signalled=False, returncode=proc.returncode)",
       "        out.update(already_exited=True, group_signalled=False, returncode=proc.returncode, stopped=True)"),),
     _k_r4_p1_6_teardown_preserves_workdir),
    ("R4 P1-7a: direct POST UID checked only for truthiness",
     (("    if not valid_uid(uid):\n", "    if not uid:\n"),),
     _k_r4_p1_7_post_uid_strict),
    ("R4 P1-7b: UID validation helper accepts any truthy value",
     (("    return isinstance(uid, str) and bool(uid)", "    return bool(uid)"),),
     _k_r4_p1_7_post_uid_strict),
    ("R4 P1-7c: invalid POST UID clears the pending intent",
     (("        state.protocol_errors.append(msg)\n",
       "        state.protocol_errors.append(msg)\n        state.pending_creates.remove(intent)\n"),),
     _k_r4_p1_7_post_uid_strict),
    ("R4 P1-8a: foreign object resolves the ambiguous intent",
     (("INTENT_RESOLVED = (\"discovered_owned\",)", "INTENT_RESOLVED = (\"discovered_owned\", \"foreign_object_present\")"),),
     _k_r4_p1_8_foreign_object_never_resolves),
    ("R4 P1-8b: foreign object drops the pending intent",
     (("        return {\"ok\": False, \"status\": status, \"outcome\": \"foreign_object_present\",",
       "        state.pending_creates.remove(intent)\n"
       "        return {\"ok\": False, \"status\": status, \"outcome\": \"foreign_object_present\","),),
     _k_r4_p1_8_foreign_object_never_resolves),
    ("R4 P1-9a: retraction unlink failure suppressed",
     (("            out[\"errors\"].append(f\"unlinking it failed: {uexc}\")", "            out[\"unlinked\"] = True"),),
     _k_r4_p1_9_read_only_retraction_failure),
    ("R4 P1-9b: retraction unlink failure suppressed (metadata)",
     (("            out[\"errors\"].append(f\"unlinking it failed: {uexc}\")", "            out[\"unlinked\"] = True"),),
     _k_r4_p1_9_retraction_outcomes),
    ("R4 P1-9c: retraction directory fsync failure suppressed",
     (("            out[\"errors\"].append(f\"directory fsync after the retraction failed: {exc}\")",
       "            out[\"durable\"] = True"),),
     _k_r4_p1_9_retraction_outcomes),
    ("R4 P1-9d: retraction_failed not surfaced on stderr",
     (("        if report.get(\"retraction_failed\"):\n            log(", "        if False:\n            log("),),
     _k_r4_p1_9_read_only_retraction_failure),
    ("R4 P1-9e: retraction_failed not recorded in the in-memory report",
     (("            report[\"retraction_failed\"] = not retraction[\"ok\"]", "            report[\"retraction_failed\"] = False"),),
     _k_r4_p1_9_read_only_retraction_failure),
    ("R4 P1-9f: dir-fsync failure retracted but not raised (exit 0 next to a retracted report)",
     (("        if failure is not None:\n            raise failure from fsync_error",
       "        if False:\n            raise failure from fsync_error"),),
     _k_r4_p1_9_successful_retraction),
    # Astra R5 P1-1..P1-10 + P2 mutation kills
    ("R5 P1-1: pending signal read and cleared with signals unblocked",
     (("    with _kernel_signals_blocked():\n        sig = _PENDING_SIGNAL\n        _PENDING_SIGNAL = None\n    return sig",
       "    sig = _PENDING_SIGNAL\n    _PENDING_SIGNAL = None\n    return sig"),),
     _k_r5_p1_1_take_pending_is_atomic),
    ("R5 P1-2a: namespace with foreign / unresolved contents deleted anyway (cascade)",
     (("            if rec.resource == \"namespaces\" and rec.name in state.preserved_namespaces:", "            if False:"),),
     _k_r5_p1_2_namespace_preserved_for_unresolved_create),
    ("R5 P1-2b: unresolved namespaced intent does not mark its namespace",
     (("        state.preserved_namespaces.setdefault(namespace, []).append(why)", "        pass"),),
     _k_r5_p1_2_namespace_preserved_for_unresolved_create),
    ("R5 P1-2c: foreign UID found at a namespaced name does not mark the namespace",
     (("            if rec.namespace is not None and res.get(\"confirmed\") == \"uid_replaced\":", "            if False:"),),
     _k_r5_p1_2_namespace_preserved_for_uid_replaced),
    ("R5 P1-3a: malformed live UID after DELETE 409 certifies replacement",
     (("                if not valid_uid(cur_uid):\n", "                if False:\n"),),
     _k_r5_p1_3_malformed_uid_after_409),
    ("R5 P1-3b: malformed live UID after DELETE 2xx certifies replacement",
     (("                    if not valid_uid(live_uid):\n", "                    if False:\n"),),
     _k_r5_p1_3_malformed_uid_after_202),
    ("R5 P1-3c: teardown drops the malformed-UID protocol error",
     (("            if res.get(\"protocol_error\"):\n                state.protocol_errors.append(str(res.get(\"error\")))",
       "            if False:\n                state.protocol_errors.append(str(res.get(\"error\")))"),),
     _k_r5_p1_3_protocol_error_recorded),
    ("R5 P1-4a: unquoted null / ~ read as the strings \"null\" / \"~\"",
     (("    if plain in _YAML_NULL_PLAIN:\n        return None", "    if False:\n        return None"),),
     _k_r5_p1_4_unquoted_null_context_refused),
    ("R5 P1-4b: null mapping keys accepted as strings",
     (("            if key in _YAML_NULL_PLAIN:", "            if False:"),),
     _k_r5_p1_4_null_key_refused),
    ("R5 P1-5a: server URL userinfo accepted",
     (("    if url_has_userinfo(server):", "    if False:"),),
     _k_r5_p1_5_userinfo_url_refused),
    ("R5 P1-5b: KSM kubeconfig rendered with a userinfo server URL",
     (("    if not isinstance(info.server, str) or url_has_userinfo(info.server):", "    if False:"),),
     _k_r5_p1_5_render_refuses_userinfo),
    ("R5 P1-5c: userinfo diagnostics echo the raw URL",
     (("        raise GateError(f\"kubeconfig server URL must not carry userinfo (credentials) in its authority, \"\n"
       "                        f\"got {redact_url(server)!r}\")",
       "        raise GateError(f\"kubeconfig server URL must not carry userinfo (credentials) in its authority, \"\n"
       "                        f\"got {server!r}\")"),),
     _k_r5_p1_5_userinfo_url_refused),
    ("R5 P1-6a: KSM launched from the on-disk pathname instead of the sealed exec memfd",
     (("    argv = build_ksm_argv(binary.proc_path(), kubeconfig.proc_path(), port, tport)",
       "    argv = build_ksm_argv(binary.source, kubeconfig.proc_path(), port, tport)"),),
     _k_r5_p1_6_both_launches_exec_sealed_bytes),
    ("R5 P1-6b: exec memfd seals / digest not re-verified at launch",
     (("    binary.verify()\n    kubeconfig.verify()\n", "    kubeconfig.verify()\n"),),
     _k_r5_p1_6_launch_reverifies_exec_memfd),
    ("R5 P1-6c: sealed executable digest not checked against the pin",
     (("    if got != expected_sha256:\n", "    if False:\n"),),
     _k_r5_p1_6_seal_checks_digest),
    ("R5 P1-6d: self-report runs the on-disk binary",
     (("                cp = subprocess.run([binary.proc_path(), *args],", "                cp = subprocess.run([binary.source, *args],"),),
     _k_r5_p1_6_real_deps_seal_and_self_report),
    ("R5 P1-6e: RealDeps hands out the unsealed path",
     (("        sealed = seal_verified_executable(path, info[\"sha256\"], on_sealed=on_sealed)\n        return sealed, {**info, \"exec\": sealed.describe()}",
       "        return path, {**info, \"exec\": str(path)}"),),
     _k_r5_p1_6_real_deps_seal_and_self_report),
    ("R5 P1-6f: exec memfd not closed by teardown",
     (("    if isinstance(state.ksm_executable, SealedMemfd):\n        state.ksm_executable.close()\n", ""),),
     _k_r5_p1_6_teardown_closes_exec_memfd),
    ("R5 P1-7a: PermissionError from the group SIGKILL suppressed",
     (("    except ProcessLookupError:\n        return None\n    except OSError as exc:",
       "    except (ProcessLookupError, PermissionError):\n        return None\n    except OSError as exc:"),),
     _k_r5_p1_7_straggler_kill_eperm),
    ("R5 P1-7b: failed zombie-group kill reported as stopped",
     (("        if zombie_kill_error is not None:", "        if False:"),),
     _k_r5_p1_7_zombie_group_kill_eperm),
    ("R5 P1-7c: failed straggler kill reported as stopped",
     (("    if straggler_kill_error is not None:", "    if False:"),),
     _k_r5_p1_7_straggler_kill_eperm),
    ("R5 P1-7d: failed forced SIGKILL ignored",
     (("        if sigkill_error is not None:", "        if False:"),),
     _k_r5_p1_7_sigkill_eperm),
    ("R5 P1-7e: work dir removed after a failed group kill",
     (("        if zombie_kill_error is not None:", "        if False:"),),
     _k_r5_p1_7_teardown_keeps_workdir),
    ("R5 P1-8a: publications to one destination not serialized (no lock)",
     (("        fcntl.flock(dfd, fcntl.LOCK_EX)\n", ""),),
     _k_r5_p1_8_publishers_serialized),
    ("R5 P1-8b: retraction does not verify the destination is still our committed inode",
     (("    return (cur.st_dev, cur.st_ino) == committed", "    return True"),),
     _k_r5_p1_8_retraction_never_touches_foreign_report),
    ("R5 P1-9a: absorbed-signal diagnostics written before the durability failure is handled",
     (("        failure: ReportPublicationError | None = None\n",
       "        for sig in meta[\"absorbed_signals\"]:\n"
       "            log(f\"signal {sig} after the report commit: absorbed (report and exit code agree)\")\n"
       "        meta[\"absorbed_signals\"] = []\n"
       "        failure: ReportPublicationError | None = None\n"),),
     _k_r5_p1_9_retraction_before_diagnostics),
    ("R5 P1-9b: diagnostic stderr write can raise",
     (("    try:\n        print(f\"[{NODE_ID}] {msg}\", file=sys.stderr, flush=True)\n    except (OSError, ValueError, AttributeError):\n        _neutralize_stderr()",
       "    print(f\"[{NODE_ID}] {msg}\", file=sys.stderr, flush=True)"),),
     _k_r5_p1_9_retraction_before_diagnostics),
    ("R5 P1-10a: parent of a newly created report dir not fsynced",
     (("                os.fsync(sub)\n                os.fsync(dfd)\n", "                os.fsync(sub)\n"),),
     _k_r5_p1_10_new_ancestors_fsynced),
    ("R5 P1-10b: newly created report ancestor re-opened following symlinks",
     (("            sub = os.open(comp, _DIR_OPEN_FLAGS, dir_fd=dfd)", "            sub = os.open(comp, follow_flags, dir_fd=dfd)"),),
     _k_r5_p1_10_new_ancestor_symlink_refused),
    ("R5 P2: work dir creation not deferred through registration",
     (("    with _defer_signals():\n        state.workdir_pin = deps.make_workdir(cfg)",
       "    if True:\n        state.workdir_pin = deps.make_workdir(cfg)"),),
     _k_r5_p2_sigterm_after_workdir_creation),
    ("R6 P1-1a: F_ADD_SEALS without a 3.12 fallback",
     (("_F_ADD_SEALS = getattr(fcntl, \"F_ADD_SEALS\", 1033)", "_F_ADD_SEALS = fcntl.F_ADD_SEALS"),),
     _k_r6_p1_1_seals_without_fcntl_constants),
    ("R6 P1-1b: F_GET_SEALS without a 3.12 fallback",
     (("_F_GET_SEALS = getattr(fcntl, \"F_GET_SEALS\", 1034)", "_F_GET_SEALS = fcntl.F_GET_SEALS"),),
     _k_r6_p1_1_seals_without_fcntl_constants),
    ("R6 P1-1c: sealing refused when fcntl lacks F_ADD_SEALS",
     (("    if memfd_create is None:\n", "    if memfd_create is None or not hasattr(fcntl, \"F_ADD_SEALS\"):\n"),),
     _k_r6_p1_1_seals_without_fcntl_constants),
    ("R6 P1-2a: delete phase untracks a replaced UID without preserving the namespace",
     (("    if rec.namespace is not None and res.get(\"confirmed\") == \"uid_replaced\":\n        # Another client",
       "    if False:\n        # Another client"),),
     _k_r6_p1_2_delete_phase_uid_replaced_preserves_ns),
    ("R6 P1-2b: teardown deletes the namespace after an unconfirmed child delete",
     (("            elif rec.namespace is not None and not res.get(\"ok\"):", "            elif False:"),),
     _k_r6_p1_2_unconfirmed_child_preserves_ns),
    ("R6 P1-2c: malformed child UID does not preserve the namespace",
     (("            elif rec.namespace is not None and not res.get(\"ok\"):",
       "            elif rec.namespace is not None and not res.get(\"ok\") and not res.get(\"protocol_error\"):"),),
     _k_r6_p1_2_malformed_child_uid_preserves_ns),
    ("R6 P1-3a: `not a key: value` error echoes the raw line",
     (("raise _yaml_error(lineno, \"not a `key: value` line\")",
       "raise _yaml_error(lineno, f\"not a `key: value` line: {body!r}\")"),),
     _k_r6_p1_3_cli_never_leaks),
    ("R6 P1-3b: nested-value error echoes the scalar",
     (("raise _yaml_error(lineno, \"unsupported nested value\")",
       "raise _yaml_error(lineno, f\"unsupported nested value {plain!r}\")"),),
     _k_r6_p1_3_yaml_errors_never_echo_text),
    ("R6 P1-3c: duplicate-key error echoes the key",
     (("raise _yaml_error(tok.lineno, \"duplicate mapping key\")",
       "raise _yaml_error(tok.lineno, f\"duplicate key {key!r}\")"),),
     _k_r6_p1_3_yaml_errors_never_echo_text),
    ("R6 P1-4a: broken stderr left in place (exit-time flush fails -> 120)",
     (("        _neutralize_stderr()\n", "        pass\n"),),
     _k_r6_p1_4_broken_stderr_neutralized),
    ("R6 P1-4b: broken stderr fd not redirected to /dev/null",
     (("            os.dup2(devnull, fd)\n", "            pass\n"),),
     _k_r6_p1_4_broken_stderr_neutralized),
    ("R6 P1-4c: sys.stderr not swapped after a broken write",
     (("        sys.stderr = open(os.devnull, \"w\", encoding=\"utf-8\")", "        open(os.devnull, \"w\", encoding=\"utf-8\").close()"),),
     _k_r6_p1_4_broken_stderr_neutralized),
    ("R6 P1-5a: binary acquisition deferred again",
     (("        binary, ksm_info = deps.ensure_ksm_binary(\n",
       "        with _defer_signals():\n          binary, ksm_info = deps.ensure_ksm_binary(\n"),),
     _k_r6_p1_5_acquisition_cancellable),
    ("R6 P1-5b: exec memfd creation + registration not deferred",
     (("        with _defer_signals():\n            fd = _sealed_memfd(KSM_EXEC_MEMFD_NAME",
       "        if True:\n            fd = _sealed_memfd(KSM_EXEC_MEMFD_NAME"),),
     _k_r6_p1_5_seal_deferred_no_leak),
    ("R6 P1-5c: unregistered exec memfd leaked on cancellation",
     (("        if fd >= 0 and not registered:\n            os.close(fd)\n", "        if False:\n            pass\n"),),
     _k_r6_p1_5_seal_deferred_no_leak),
    ("R6 P1-5d: RealDeps never registers the memfd before the deferred signal",
     (("        sealed = seal_verified_executable(path, info[\"sha256\"], on_sealed=on_sealed)",
       "        sealed = seal_verified_executable(path, info[\"sha256\"])"),),
     _k_r6_p1_5_real_deps_registers),
)


class MutationChecks(unittest.TestCase):
    """Each killer passes on the real harness and fails on its mutant."""

    def test_every_killer_passes_on_the_real_harness(self) -> None:
        original = load_variant("ksm_unmutated")
        try:
            for name, _, killer in MUTANTS:
                with self.subTest(mutant=name):
                    self.assertTrue(killer(original), f"killer for {name!r} fails on the real harness")
        finally:
            sys.modules.pop("ksm_unmutated", None)

    def test_every_mutant_is_killed(self) -> None:
        survived: list[str] = []
        for i, (name, repl, killer) in enumerate(MUTANTS):
            with self.subTest(mutant=name):
                mname = f"ksm_mutant_{i}"
                try:
                    try:
                        mutant = load_variant(mname, repl)
                    except StaleMutationAnchor:
                        raise
                    except Exception:  # noqa: BLE001 - mutant cannot even import here (e.g. CPython 3.12 fcntl)
                        killed = True
                    else:
                        try:
                            killed = not killer(mutant)
                        except Exception:  # noqa: BLE001 - a crash also counts as detection
                            killed = True
                finally:
                    sys.modules.pop(mname, None)
                if not killed:
                    survived.append(name)
                self.assertTrue(killed, f"mutant survived: {name}")
        print(f"\n[mutation] {len(MUTANTS) - len(survived)}/{len(MUTANTS)} mutants killed", file=sys.stderr)


if __name__ == "__main__":
    unittest.main()
