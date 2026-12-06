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
import copy
import gzip
import hashlib
import io
import json
import math
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest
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


class FakeApi:
    """In-memory Kubernetes-ish API: CRUD, merge-patch, CSR approval, discovery."""

    def __init__(self, version: Any = None, unserved: tuple[str, ...] = (), fail_create: str | None = None,
                 node_name: str = mod.DEFAULT_NODE_NAME) -> None:
        self.version = RUSTKUBE_VERSION if version is None else version
        self.unserved = set(unserved)
        self.fail_create = fail_create
        self.store: dict[tuple[str, str | None, str], dict[str, Any]] = {}
        self.rv = 100
        self.calls: list[tuple[str, str]] = []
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
        self.calls.append((method, path))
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
            return 201, copy.deepcopy(self._put(key, obj))
        if key not in self.store:
            return 404, {"message": "NotFound"}
        obj = self.store[key]
        if method == "GET":
            return 200, copy.deepcopy(obj)
        if method == "PATCH" and sub is None:
            if content_type != "application/merge-patch+json":
                return 415, {"message": "unsupported patch"}
            meta = obj["metadata"]
            new = merge_patch(obj, body)
            new["metadata"] = {**meta, **new.get("metadata", {})}
            return 200, copy.deepcopy(self._put(key, new))
        if method == "PUT" and sub == "approval":
            obj["status"] = copy.deepcopy(body.get("status", {}))
            return 200, copy.deepcopy(self._put(key, obj))
        if method == "DELETE" and sub is None:
            want = ((body or {}).get("preconditions") or {}).get("uid")
            if want and want != obj["metadata"]["uid"]:
                return 409, {"message": "Precondition failed: UID"}
            del self.store[key]
            if resource == "namespaces":
                for k in [k for k in self.store if k[1] == name]:
                    del self.store[k]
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
        else:
            emit(family, 1)
    return lines


class FakeKsm:
    """Renders /metrics and /telemetry from a FakeApi store, with fault injection."""

    def __init__(self, label: str, api: FakeApi, *, list_errors: dict[str, float] | None = None,
                 watch_errors: dict[str, float] | None = None, drop_types: tuple[str, ...] = (),
                 hide: tuple[str, ...] = (), freeze: bool = False, ignore_updates: bool | tuple[str, ...] = False,
                 ignore_deletes: bool = False, die_after: int | None = None, log: str = "",
                 malformed: bool = False, build_version: str | None = None, watchlist: bool = False) -> None:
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
        self.malformed = malformed
        self.watchlist = watchlist
        self.build_version = PIN["version"] if build_version is None else build_version
        self.cache: dict[Any, dict[str, Any]] = copy.deepcopy(api.store)
        self.scrapes = 0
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
        self._refresh()
        out = ["# HELP kube_pod_info Information about pod.", "# TYPE kube_pod_info gauge"]
        for (resource, ns, name), obj in sorted(self.cache.items(), key=lambda kv: (kv[0][0], kv[0][1] or "", kv[0][2])):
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

    def stop(self) -> dict[str, Any]:
        self.stopped = True
        return {"stopped": True, "signal": "SIGTERM"}


class FakeServer:
    def __init__(self, workdir: pathlib.Path) -> None:
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.up = True


class FakeDeps:
    def __init__(self, api: FakeApi, tmp_base: str, *, ksm_opts: dict[str, dict[str, Any]] | None = None,
                 help_resources: list[str] | None = None, version_text: str | None = None,
                 server_stop_ok: bool = True) -> None:
        self.api = api
        self.tmp_base = tmp_base
        self.ksm_opts = ksm_opts or {}
        self.help_resources = sorted(TYPES) if help_resources is None else help_resources
        self.version_text = version_text or f"kube-state-metrics, version {PIN['version']} (branch: , revision: unknown)\n"
        self.server_stop_ok = server_stop_ok
        self.now = 0.0
        self.ksms: list[FakeKsm] = []
        self.server: FakeServer | None = None
        self.workdirs: list[pathlib.Path] = []

    def sleep(self, seconds: float) -> None:
        self.now += max(seconds, 0.25)

    def monotonic(self) -> float:
        self.now += 0.001
        return self.now

    def ensure_ksm_binary(self, cfg: Any, versions: dict[str, Any]) -> tuple[pathlib.Path, dict[str, Any]]:
        return pathlib.Path("/nonexistent/kube-state-metrics"), {"version": PIN["version"], "source": "fake"}

    def ksm_self_report(self, binary: pathlib.Path) -> dict[str, Any]:
        help_text = (
            "      --port int     Port to expose metrics on. (default 8080)\n"
            "      --resources string   Comma-separated list of resources to be enabled. "
            f'Defaults to "{",".join(self.help_resources)}"\n'
        )
        return {"version_text": self.version_text, "help_text": help_text}

    def make_workdir(self, cfg: Any) -> pathlib.Path:
        path = mod.make_workdir(self.tmp_base)
        self.workdirs.append(path)
        return path

    def remove_workdir(self, path: pathlib.Path | None) -> dict[str, Any]:
        return mod.remove_workdir(path)

    def start_server(self, cfg: Any, workdir: pathlib.Path) -> FakeServer:
        self.server = FakeServer(workdir)
        return self.server

    def stop_server(self, server: FakeServer) -> dict[str, Any]:
        server.up = False
        return {"stopped": self.server_stop_ok}

    def server_alive(self, server: FakeServer) -> bool:
        return server.up

    def server_log(self, server: FakeServer) -> str:
        return ""

    def connect(self, kubeconfig: pathlib.Path, workdir: pathlib.Path, cfg: Any) -> FakeApi:
        return self.api

    def make_csr_pem(self, workdir: pathlib.Path, common_name: str) -> str:
        return FAKE_CSR

    def start_ksm(self, binary: pathlib.Path, kubeconfig: pathlib.Path, workdir: pathlib.Path, label: str,
                  cfg: Any) -> FakeKsm:
        ksm = FakeKsm(label, self.api, **self.ksm_opts.get(label, {}))
        self.ksms.append(ksm)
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
        text = (
            "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: " + ca + "\n"
            "    server: https://127.0.0.1:16443\n  name: rk\nusers:\n- name: admin\n  user:\n"
            "    client-certificate-data: " + base64.b64encode(b"CERT").decode() + "\n"
            "    client-key-data: " + base64.b64encode(b"KEY").decode() + "\n"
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
        text = (
            'clusters:\n- cluster:\n    certificate-authority: "ca.crt"\n'
            '    server: "https://[::1]:7443"\nusers:\n- user:\n    token: "abc.def"\n'
        )
        info = mod.parse_kubeconfig_text(text, self.tmp)
        self.assertEqual((info.host, info.port), ("::1", 7443))
        self.assertEqual(info.ca_pem, b"FILE CA")
        self.assertEqual(info.token, "abc.def")

    def test_kubeconfig_rejections(self) -> None:
        for text in (
            "clusters: []\n",
            "    server: http://127.0.0.1:8080\n",
            "    server: https://127.0.0.1:1\n    server: https://127.0.0.2:2\n",
            "    server: https://127.0.0.1:1\n    certificate-authority-data: !!notbase64\n",
            "    server: https://127.0.0.1:1\n    client-key: missing.key\n",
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
        kc.write_text("    server: https://192.0.2.10:6443\n", encoding="utf-8")
        with self.assertRaises(mod.TargetRefusedError):
            mod.RealDeps().connect(kc, self.tmp, fast_cfg(owned=False))
        api = mod.RealDeps().connect(kc, self.tmp, fast_cfg(owned=False, allow_non_loopback=True))
        self.assertEqual((api.host, api.port), ("192.0.2.10", 6443))

    def test_client_cert_without_key_is_rejected(self) -> None:
        info = mod.KubeconfigInfo("https://127.0.0.1:1", "127.0.0.1", 1, None, b"CERT", None, None, False)
        with self.assertRaises(mod.GateError):
            mod.build_ssl_context(info, self.tmp / "tls")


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
        for obj in self.plan:
            if obj.resource.endswith("webhookconfigurations"):
                for hook in obj.body["webhooks"]:
                    self.assertEqual(hook["rules"][0]["resources"], ["gadgets"])
                    self.assertEqual(hook["failurePolicy"], "Ignore")
            if obj.resource in ("validatingadmissionpolicies", "mutatingadmissionpolicies"):
                self.assertEqual(obj.body["spec"]["matchConstraints"]["resourceRules"][0]["apiGroups"],
                                 ["ksm.example.com"])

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
        opts = dict(explicit=None, cache_dir=self.tmp / "cache", offline=False, fetcher=reg)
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
        self.assertEqual(path.parent.name, "linux-amd64")
        self.assertEqual(self.leftovers(), [])
        n = len(reg.gets)
        path2, info2 = self.acquire(reg)
        self.assertEqual((path2, info2["source"]), (path, "cache"))
        self.assertEqual(len(reg.gets), n)

    def test_corrupt_cache_is_replaced(self) -> None:
        reg = FakeRegistry()
        path, _ = self.acquire(reg)
        path.write_bytes(b"tampered")
        path2, info = self.acquire(reg)
        self.assertEqual(info["source"], "registry")
        self.assertEqual(path2.read_bytes(), reg.binary)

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
        self.assertEqual((path, info["source"]), (good.resolve(), "--ksm-bin"))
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
                                   fetcher=FakeRegistry())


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
        self.assertEqual((res["stopped"], res["signal"]), (True, "SIGTERM"))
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
        self.assertEqual((res["stopped"], res["signal"]), (True, "SIGKILL"))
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
        self.assertTrue(mod.stop_process_group(None)["stopped"])

    def test_workdir_lifecycle_and_guard(self) -> None:
        wd = mod.make_workdir(str(self.tmp))
        self.assertTrue(wd.name.startswith(mod.WORKDIR_PREFIX))
        self.assertEqual(wd.stat().st_mode & 0o777, 0o700)
        (wd / "f").write_text("x")
        self.assertTrue(mod.remove_workdir(wd)["removed"])
        self.assertFalse(wd.exists())
        foreign = self.tmp / "not-ours"
        foreign.mkdir()
        res = mod.remove_workdir(foreign)
        self.assertFalse(res["removed"])
        self.assertTrue(foreign.exists())
        self.assertTrue(mod.remove_workdir(None)["removed"])

    def test_read_tail_and_report_writer(self) -> None:
        p = self.tmp / "log"
        p.write_bytes(b"a" * 100 + b"TAIL")
        self.assertEqual(mod.read_tail(p, 4), "TAIL")
        self.assertEqual(mod.read_tail(self.tmp / "absent"), "")
        out = self.tmp / "sub" / "report.json"
        mod.write_report({"verdict": "pass"}, str(out))
        self.assertEqual(json.loads(out.read_text())["verdict"], "pass")
        self.assertEqual(list(out.parent.iterdir()), [out])


# ---------------------------------------------------------------------------
# End-to-end gate runs against fakes
# ---------------------------------------------------------------------------


class GateRuns(TmpCase):
    def run_gate(self, owned: bool = True, api: FakeApi | None = None, **deps_kw: Any) -> tuple[dict, FakeDeps]:
        api = api or FakeApi()
        deps = FakeDeps(api, str(self.tmp), **deps_kw)
        report = mod.run_gate(fast_cfg(owned=owned), deps)
        # Teardown always leaves no work dir and no running KSM behind.
        for wd in deps.workdirs:
            self.assertFalse(wd.exists(), wd)
        for ksm in deps.ksms:
            self.assertTrue(ksm.stopped, ksm.label)
        self.assertEqual(list(self.tmp.iterdir()), [])
        return report, deps

    def assertFailed(self, report: dict, needle: str, verdict: str = "fail", phase: str | None = None) -> None:
        self.assertEqual(report["verdict"], verdict, report["errors"])
        self.assertTrue(any(needle in e for e in report["errors"]), (needle, report["errors"]))
        if phase is not None:
            failed = [p["name"] for p in report["phases"] if not p["ok"]]
            self.assertEqual(failed, [phase])

    def test_owned_server_happy_path(self) -> None:
        report, deps = self.run_gate(owned=True)
        self.assertEqual(report["verdict"], "pass", report["errors"])
        self.assertTrue(all(p["ok"] for p in report["phases"]))
        self.assertEqual([p["name"] for p in report["phases"]], [
            "kube-state-metrics binary", "target", "discovery", "watch instance: initial sync",
            "seed (create) via watch", "mutations via watch", "relist instance", "delete via watch",
            "telemetry and logs"])
        self.assertEqual(len(report["mutations"]), 9)
        self.assertTrue(all(m["ok"] for m in report["mutations"]))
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

    def test_watchlist_mode_passes_and_records_sync_mode(self) -> None:
        opts = {"watchlist": True}
        report, _ = self.run_gate(ksm_opts={"watch": opts, "relist": opts})
        self.assertEqual(report["verdict"], "pass", report["errors"])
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
        self.assertEqual(report["verdict"], "pass", report["errors"])
        self.assertEqual(len(report["mutations"]), 7)
        self.assertEqual(set(api.store), before)
        self.assertIsNone(deps.server)
        self.assertEqual(api.store[("nodes", None, "existing-node")]["spec"], {})
        deletes = [p for m, p in api.calls if m == "DELETE"]
        self.assertIn("/api/v1/namespaces/ksm-e2e-t0k3n", deletes)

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

    def test_dirty_teardown_fails_an_otherwise_passing_run(self) -> None:
        report, _ = self.run_gate(server_stop_ok=False)
        self.assertFailed(report, "teardown was not clean")
        self.assertTrue(all(p["ok"] for p in report["phases"]))

    def test_unexpected_exception_is_an_error_with_teardown(self) -> None:
        api = FakeApi()
        api.request = None  # type: ignore[assignment]
        report, _ = self.run_gate(api=api)
        self.assertEqual(report["verdict"], "error")
        self.assertTrue(report["teardown"]["ok"])

    def test_main_exit_codes_and_report(self) -> None:
        out = self.tmp.parent / f"{self.tmp.name}-report.json"
        try:
            for api, code, verdict in ((FakeApi(), 0, "pass"), (FakeApi(version=UPSTREAM_VERSION), 3, "refused"),
                                       (FakeApi(unserved=("leases",)), 1, "fail")):
                with self.subTest(verdict=verdict):
                    deps = FakeDeps(api, str(self.tmp))
                    argv = ["--kubeconfig", "/nonexistent/kc", "--report-out", str(out),
                            "--startup-timeout", "5", "--sync-timeout", "5", "--converge-timeout", "5"]
                    self.assertEqual(mod.main(argv, deps), code)
                    rep = json.loads(out.read_text())
                    self.assertEqual((rep["node"], rep["verdict"]), (mod.NODE_ID, verdict))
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
# Mutation checks: every mutant of the harness must be caught
# ---------------------------------------------------------------------------


def load_variant(name: str, replacements: tuple[tuple[str, str], ...] = ()) -> types.ModuleType:
    src = MOD_PATH.read_text(encoding="utf-8")
    for old, new in replacements:
        count = src.count(old)
        if count != 1:
            raise RuntimeError(f"mutation anchor {old!r} occurs {count} times")
        src = src.replace(old, new)
    module = types.ModuleType(name)
    module.__file__ = str(MOD_PATH)
    sys.modules[name] = module
    try:
        exec(compile(src, str(MOD_PATH), "exec"), module.__dict__)  # noqa: S102 - our own source
    except BaseException:
        sys.modules.pop(name, None)
        raise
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
        foreign = pathlib.Path(d) / "foreign"
        foreign.mkdir()
        m.remove_workdir(foreign)
        return foreign.exists()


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


def _gate_report(m: types.ModuleType, owned: bool = True, **deps_kw: Any) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        deps = FakeDeps(FakeApi(), d, **deps_kw)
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
        rep = m.run_gate(fast_cfg(owned=False), FakeDeps(api, d))
        return rep["verdict"] == "refused" and not [c for c in api.calls if c[0] != "GET"]


def _k_cleanup_uid(m: types.ModuleType) -> bool:
    with tempfile.TemporaryDirectory(prefix="rk-ksm-unit-") as d:
        api = FakeApi()
        before = set(api.store)
        m.run_gate(fast_cfg(owned=False), FakeDeps(api, d))
        return set(api.store) == before


def _k_sigterm_first(m: types.ModuleType) -> bool:
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
    return m.stop_process_group(proc, grace_s=1.0).get("signal") == "SIGTERM"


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
    ("work dir guard removed", (("    if not path.name.startswith(WORKDIR_PREFIX):", "    if False:"),),
     _k_workdir_guard),
    ("collector coverage check removed", (("    if missing:\n        raise GateError(f\"seed plan does not cover",
                                           "    if False:\n        raise GateError(f\"seed plan does not cover"),),
     _k_coverage),
    ("dirty teardown ignored", (('            if report["verdict"] == "pass":\n                report["verdict"] = "fail"',
                                 '            if report["verdict"] == "pass":\n                report["verdict"] = "pass"'),),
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
                    mutant = load_variant(mname, repl)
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
