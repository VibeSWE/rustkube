#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-discovery`: live unmodified `kubectl`
(v1.36 / v1.37 / v1.38 skew matrix) discovery & OpenAPI compatibility suite
against `rk-apiserver`.

Verifies every exit criterion of `test-kubectl-discovery`:
  1. `kubectl version --output=json` and text output against `/version`,
     including exact normalized match against K3s v1.37.3 goldens.
  2. `kubectl api-versions` exact match against projected K3s v1.37.3 goldens
     for all 14 served groups.
  3. `kubectl api-resources -o wide` across all 14 served groups and
     all 7 columns (`NAME`, `SHORTNAMES`, `APIVERSION`, `NAMESPACED`, `KIND`,
     `VERBS`, `CATEGORIES`) derived independently from K3s v1.37.3 discovery
     goldens (`api-resources-core`, `raw-apis-apps-v1`) and the frozen K3s
     v1.37.3 per-version fixture `golden_k3s_v1_37_3_resources.json` (zero
     runtime dependency on `apigen/ir`), plus filtering and sorting checks.
  4. `kubectl explain pods`, `deployments.spec.template.spec.containers`,
     `pods --recursive`, `configmap`, `configmap --recursive` (byte-exact vs
     K3s golden), `deployment.spec.strategy`, all other served groups, unknown
     kind error, and `--output=plaintext-openapiv2` (gnostic protobuf) — with
     both `-v=6` and server-side request-log proof that OpenAPI v3 is used.
  5. Shared `--cache-dir` discovery & OpenAPI cache revalidation: proves via
     both `kubectl -v=8` (`X-From-Cache: 1`) and server-side wire logs that
     `kubectl` sends `If-None-Match` and `rk-apiserver` returns `304 Not
     Modified` for `/api`, `/apis`, `/openapi/v3`, and `/openapi/v2` (gzip),
     that `/openapi/v3/<gv>?hash=...` hits immutable cache with zero server
     round-trips, that `--cached` makes zero server requests, and that live
     catalog changes rotate ETags (`304` -> `200` -> `304`).
  6. Raw discovery (`/api`, `/apis`, `/apis/apps`, `/apis/apps/v1`, `/api/v1`),
     aggregated discovery (`/api`, `/apis` JSON + protobuf), and OpenAPI v2/v3
     wire semantics compared directly against K3s v1.37.3 goldens (with
     explicit `autoscaling` version projection `v2 -> v1`), plus ETag/304,
     stale `?hash=` 301 redirect, and 406 Not Acceptable.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
GOLDEN_K3S = SKEW_DIR / "golden" / "k3s-v1.37.3" / "full-cluster" / "discovery"
GOLDEN_K3S_RESOURCES = Path(__file__).resolve().parent / "golden_k3s_v1_37_3_resources.json"

sys.path.insert(0, str(SKEW_DIR))
from skewharness import install as skew_install  # noqa: E402
from skewharness.diffing import diff_step  # noqa: E402
from skewharness.groups.discovery import (  # noqa: E402
    AGG_ACCEPT,
    OPENAPI_V2_PB,
    OPENAPI_V2_PB_SERVED,
    _agg_filter,
    _configmap_schema,
    _openapi_paths,
    _version,
)
from skewharness.kube import KubeClient  # noqa: E402
from skewharness.normalize import Normalizer  # noqa: E402

AGG_PROTO_ACCEPT = "application/vnd.kubernetes.protobuf;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList"
OPENAPI_V3_PB = "application/com.github.proto-openapi.spec.v3@v1.0+protobuf"
OPENAPI_V3_PB_SERVED = "application/com.github.proto-openapi.spec.v3.v1.0+protobuf"
WIDE_HEADERS = ["NAME", "SHORTNAMES", "APIVERSION", "NAMESPACED", "KIND", "VERBS", "CATEGORIES"]
DEFAULT_STARTUP_TIMEOUT_S = 30.0

# The 17 served group-versions that K3s v1.37.3 also serves (core `v1` + 16 named).
SERVED_API_VERSIONS: tuple[str, ...] = (
    "admissionregistration.k8s.io/v1",
    "apps/v1",
    "autoscaling/v1",
    "autoscaling/v2",
    "batch/v1",
    "certificates.k8s.io/v1",
    "coordination.k8s.io/v1",
    "discovery.k8s.io/v1",
    "events.k8s.io/v1",
    "flowcontrol.apiserver.k8s.io/v1",
    "networking.k8s.io/v1",
    "node.k8s.io/v1",
    "policy/v1",
    "rbac.authorization.k8s.io/v1",
    "scheduling.k8s.io/v1",
    "storage.k8s.io/v1",
    "v1",
)
SERVED_API_VERSIONS_SET: frozenset[str] = frozenset(SERVED_API_VERSIONS)

# Group-versions RustKube serves by default that a default K3s v1.37.3 does NOT
# (b843c6a9 serves storagemigration.k8s.io/v1 StorageVersionMigration). There is
# no K3s golden for them: their discovery shape is pinned here from upstream
# v1.37.3 (cluster-scoped, no shortNames or categories) and appended after the
# projected K3s goldens.
RUSTKUBE_ONLY_RESOURCE_LISTS: dict[str, dict] = {
    "storagemigration.k8s.io/v1": {
        "kind": "APIResourceList",
        "apiVersion": "v1",
        "groupVersion": "storagemigration.k8s.io/v1",
        "resources": [
            {
                "name": "storageversionmigrations",
                "singularName": "storageversionmigration",
                "namespaced": False,
                "kind": "StorageVersionMigration",
                "verbs": ["create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"],
            },
            {
                "name": "storageversionmigrations/status",
                "singularName": "",
                "namespaced": False,
                "kind": "StorageVersionMigration",
                "verbs": ["get", "patch", "update"],
            },
        ],
    },
}
RUSTKUBE_ONLY_API_VERSIONS: frozenset[str] = frozenset(RUSTKUBE_ONLY_RESOURCE_LISTS)
ALL_SERVED_API_VERSIONS: frozenset[str] = SERVED_API_VERSIONS_SET | RUSTKUBE_ONLY_API_VERSIONS
GOLDEN_EXTRA_GROUPS: frozenset[str] = SERVED_API_VERSIONS_SET - frozenset({"v1", "apps/v1"})
SERVED_NAMED_GROUPS: frozenset[str] = frozenset(
    gv.split("/", 1)[0] for gv in SERVED_API_VERSIONS if "/" in gv
)

# Core/v1 resources present in K3s v1.37.3 that Phase-1 intentionally omits.
UNSERVED_CORE_RESOURCES: frozenset[str] = frozenset({"bindings", "componentstatuses"})

# Resources of a served named group-version that upstream v1.37.3 serves and
# RustKube does not yet (owning build-graph node not `done`): projected out of
# the frozen golden together with their subresources.
# (None since `cronjobs` is served.)
UNSERVED_GROUP_RESOURCES: dict[str, frozenset[str]] = {}

# Explicit group-version projections where K3s v1.37.3 prefers a newer version
# while also serving the Phase-1 version: group -> (k3s_preferred_gv, phase1_gv).
# (None since `autoscaling/v2` is served.)
VERSION_PROJECTIONS: dict[str, tuple[str, str]] = {}

WideRow = tuple[str, str, str, str, str, str, str]


def expect(cond: object, msg: object = "assertion failed") -> None:
    """Always-on check that cannot be stripped by `python3 -O` / `PYTHONOPTIMIZE`."""
    if not cond:
        raise AssertionError(str(msg))


class HarnessServer:
    """Manages a live `rk-apiserver` (`client_go_harness`) subprocess."""

    def __init__(
        self,
        binary: Path,
        workdir: Path,
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT_S,
    ) -> None:
        self.binary = binary
        self.workdir = workdir
        self.startup_timeout = startup_timeout
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.proc: subprocess.Popen[bytes] | None = None
        self.url = ""
        self.admin_url = ""

    def _read_ready_line(self, proc: subprocess.Popen[bytes]) -> str:
        if proc.stdout is None:
            raise RuntimeError("harness stdout pipe is unavailable")
        fd = proc.stdout.fileno()
        deadline = time.monotonic() + self.startup_timeout
        buf = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"harness did not emit READY within {self.startup_timeout:.1f}s "
                    f"(partial stdout={bytes(buf)!r})"
                )
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise TimeoutError(
                    f"harness did not emit READY within {self.startup_timeout:.1f}s "
                    f"(partial stdout={bytes(buf)!r})"
                )
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            nl = chunk.find(b"\n")
            if nl != -1:
                buf.extend(chunk[: nl + 1])
                break
            buf.extend(chunk)
        return buf.decode("utf-8", errors="replace")

    @staticmethod
    def _drain_stderr(proc: subprocess.Popen[bytes], timeout: float = 0.5) -> str:
        if proc.stderr is None:
            return ""
        fd = proc.stderr.fileno()
        deadline = time.monotonic() + timeout
        chunks: list[bytes] = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                break
            data = os.read(fd, 4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode("utf-8", errors="replace")

    def _cleanup(self, *, graceful: bool) -> None:
        proc = self.proc
        if proc is None:
            return
        try:
            if graceful and self.admin_url and proc.poll() is None:
                try:
                    self.admin_request("POST", "/shutdown")
                    proc.wait(timeout=10)
                except Exception:  # noqa: BLE001 - fall back to hard kill
                    pass
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            if proc.poll() is None:
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
            self.proc = None

    def __enter__(self) -> HarnessServer:
        self.proc = subprocess.Popen(
            [str(self.binary), "--kubeconfig", str(self.kubeconfig)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            start_new_session=True,
        )
        try:
            line = self._read_ready_line(self.proc)
            if not line.startswith("READY "):
                stderr = self._drain_stderr(self.proc)
                raise RuntimeError(f"harness failed to start: stdout={line!r} stderr={stderr!r}")
            info = json.loads(line.split("READY ", 1)[1])
            if not isinstance(info, dict) or not info.get("url") or not info.get("admin_url"):
                raise RuntimeError(f"malformed READY payload: {info!r}")
            self.url = str(info["url"])
            self.admin_url = str(info["admin_url"])
            return self
        except BaseException:
            self._cleanup(graceful=False)
            raise

    def __exit__(self, *exc) -> None:
        self._cleanup(graceful=True)

    def admin_request(self, method: str, path: str) -> dict | list:
        u = urlsplit(self.admin_url)
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=15)
        try:
            conn.request(method, path)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            if resp.status != 200:
                raise RuntimeError(f"admin {method} {path} returned {resp.status}: {raw}")
            return json.loads(raw)
        finally:
            conn.close()

    def clear_requests(self) -> None:
        self.admin_request("DELETE", "/requests")

    def get_requests(self) -> list[dict]:
        data = self.admin_request("GET", "/requests")
        expect(isinstance(data, list), f"expected request log list, got {type(data).__name__}")
        return data


def parse_table(text: str) -> tuple[list[str], list[tuple[str, ...]]]:
    """Parses fixed-width `kubectl api-resources` tables into (headers, rows)."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    expect(bool(lines), "empty api-resources table")
    header = lines[0]
    starts = [0] + [m.end() for m in re.finditer(r" {2,}", header)]
    names = [header[s:e].strip() for s, e in zip(starts, starts[1:] + [len(header)])]
    rows: list[tuple[str, ...]] = []
    for ln in lines[1:]:
        cells = []
        for idx, s in enumerate(starts):
            e = starts[idx + 1] if idx + 1 < len(starts) else None
            cells.append((ln[s:e] if e is not None else ln[s:]).strip())
        rows.append(tuple(cells))
    return names, rows


def parse_wide_table(text: str) -> list[WideRow]:
    """Parses `kubectl api-resources -o wide` fixed-width 7-column output."""
    names, rows = parse_table(text)
    expect(names == WIDE_HEADERS, f"unexpected api-resources -o wide header: {names}")
    return [row for row in rows]  # type: ignore[misc]


def load_golden(slot: str) -> dict[str, dict]:
    path = GOLDEN_K3S / f"kubectl-{slot}.json"
    if not path.is_file():
        raise FileNotFoundError(f"missing K3s golden transcript: {path}")
    data = json.loads(path.read_text())
    return {s["id"]: s for s in data["steps"]}


def project_k3s_api_versions(golden: dict[str, dict]) -> list[str]:
    """Projects K3s v1.37.3 `api-versions` golden onto the 14 served group-versions."""
    k3s_versions = [ln.strip() for ln in golden["api-versions"]["stdout"].splitlines() if ln.strip()]
    missing = sorted(SERVED_API_VERSIONS_SET - set(k3s_versions))
    expect(not missing, f"Phase-1 served group-versions missing from K3s api-versions golden: {missing}")
    return sorted([gv for gv in k3s_versions if gv in SERVED_API_VERSIONS_SET] + list(RUSTKUBE_ONLY_API_VERSIONS))


def project_k3s_raw_apis(golden: dict[str, dict]) -> dict:
    """Projects K3s v1.37.3 `/apis` golden (`APIGroupList`) onto Phase-1 served named groups
    with explicit, asserted version projections (`VERSION_PROJECTIONS`)."""
    doc = golden["raw-apis"]["stdout"]
    projected_groups: list[dict] = []
    seen: set[str] = set()
    for grp in doc["groups"]:
        name = grp["name"]
        if name not in SERVED_NAMED_GROUPS:
            continue
        seen.add(name)
        if name in VERSION_PROJECTIONS:
            k3s_pref, p1_gv = VERSION_PROJECTIONS[name]
            expect(
                grp["preferredVersion"]["groupVersion"] == k3s_pref,
                f"expected K3s preferredVersion for {name} to be {k3s_pref}, got {grp['preferredVersion']}",
            )
            matching = [v for v in grp["versions"] if v["groupVersion"] == p1_gv]
            expect(
                len(matching) == 1,
                f"expected {p1_gv} in K3s {name} versions, got {grp['versions']}",
            )
            projected_groups.append(
                {
                    "name": name,
                    "versions": matching,
                    "preferredVersion": matching[0],
                }
            )
        else:
            expect(
                grp["preferredVersion"]["groupVersion"] in SERVED_API_VERSIONS_SET,
                f"unexpected unprojected preferredVersion for {name}: {grp['preferredVersion']}",
            )
            projected_groups.append(grp)
    expect(seen == SERVED_NAMED_GROUPS, f"missing served named groups in K3s raw-apis: {SERVED_NAMED_GROUPS - seen}")
    for gv in sorted(RUSTKUBE_ONLY_API_VERSIONS):
        group, version = gv.split("/", 1)
        ver = {"groupVersion": gv, "version": version}
        projected_groups.append({"name": group, "versions": [ver], "preferredVersion": ver})
    return {
        "kind": doc["kind"],
        "apiVersion": doc["apiVersion"],
        "groups": projected_groups,
    }


def project_k3s_aggregated_apis(golden: dict[str, dict]) -> dict:
    """Projects K3s v1.37.3 filtered `aggregated-apis` golden onto Phase-1 served named groups."""
    step = golden["aggregated-apis"]["stdout"]
    body = step["body"]
    projected: list[dict] = []
    seen: set[str] = set()
    for grp in body["groups"]:
        name = grp["name"]
        if name not in SERVED_NAMED_GROUPS:
            continue
        seen.add(name)
        if name in VERSION_PROJECTIONS:
            k3s_pref, p1_gv = VERSION_PROJECTIONS[name]
            k3s_pref_ver = k3s_pref.split("/", 1)[1]
            p1_ver = p1_gv.split("/", 1)[1]
            expect(
                grp["versions"] == [k3s_pref_ver, p1_ver],
                f"unexpected K3s aggregated versions for {name}: {grp['versions']}",
            )
            projected.append({"name": name, "versions": [p1_ver]})
        else:
            projected.append(grp)
    expect(seen == SERVED_NAMED_GROUPS, f"missing served named groups in K3s aggregated-apis: {SERVED_NAMED_GROUPS - seen}")
    return {
        "status": step["status"],
        "headers": step["headers"],
        "body": {
            "kind": body["kind"],
            "apiVersion": body["apiVersion"],
            "groups": projected,
        },
    }


def project_k3s_openapi_v3_index(golden: dict[str, dict]) -> list[str]:
    """Projects K3s v1.37.3 `/openapi/v3` index golden onto the 14 served paths."""
    want_paths = {("api/v1" if gv == "v1" else f"apis/{gv}") for gv in SERVED_API_VERSIONS}
    k3s_paths = golden["openapi-v3-index"]["stdout"]
    missing = sorted(want_paths - set(k3s_paths))
    expect(not missing, f"Phase-1 OpenAPI v3 paths missing from K3s golden: {missing}")
    return [p for p in k3s_paths if p in want_paths]


def _rows_from_api_resource_list(doc: dict) -> list[WideRow]:
    gv = doc["groupVersion"]
    rows: list[WideRow] = []
    for res in doc["resources"]:
        if "/" in res["name"]:
            continue
        rows.append(
            (
                res["name"],
                ",".join(res.get("shortNames", [])),
                gv,
                "true" if res["namespaced"] else "false",
                res["kind"],
                ",".join(sorted(res.get("verbs", []))),
                ",".join(res.get("categories", [])),
            )
        )
    return rows


def load_frozen_k3s_resource_lists() -> dict[str, dict]:
    """Loads the independent frozen K3s v1.37.3 per-version `APIResourceList`
    fixture for the 12 served groups beyond core `v1` and `apps/v1`."""
    if not GOLDEN_K3S_RESOURCES.is_file():
        raise FileNotFoundError(f"missing frozen K3s v1.37.3 resource golden: {GOLDEN_K3S_RESOURCES}")
    raw = json.loads(GOLDEN_K3S_RESOURCES.read_text())
    expect(raw.get("kubernetesVersion") == "v1.37.3", f"unexpected golden version: {raw.get('kubernetesVersion')!r}")
    gvs = raw.get("groupVersions")
    expect(isinstance(gvs, dict), f"expected groupVersions map in {GOLDEN_K3S_RESOURCES}")
    expect(
        frozenset(gvs) == GOLDEN_EXTRA_GROUPS,
        f"frozen K3s resource golden group mismatch: got {sorted(gvs)} want {sorted(GOLDEN_EXTRA_GROUPS)}",
    )
    for gv, doc in gvs.items():
        expect(doc.get("kind") == "APIResourceList", f"{gv}: unexpected kind {doc.get('kind')!r}")
        expect(doc.get("apiVersion") == "v1", f"{gv}: unexpected apiVersion {doc.get('apiVersion')!r}")
        expect(doc.get("groupVersion") == gv, f"{gv}: mismatched groupVersion {doc.get('groupVersion')!r}")
        expect(isinstance(doc.get("resources"), list) and bool(doc["resources"]), f"{gv}: empty resources")
    expect(
        set(UNSERVED_GROUP_RESOURCES) <= set(gvs),
        f"unserved-resource projection names unknown group-versions: {sorted(set(UNSERVED_GROUP_RESOURCES) - set(gvs))}",
    )
    projected: dict[str, dict] = {}
    for gv, doc in gvs.items():
        unserved = UNSERVED_GROUP_RESOURCES.get(gv, frozenset())
        names = {r["name"] for r in doc["resources"]}
        expect(unserved <= names, f"{gv}: projected-out resources {sorted(unserved - names)} missing from the golden")
        kept = [r for r in doc["resources"] if r["name"].split("/", 1)[0] not in unserved]
        expect(bool(kept), f"{gv}: projection left no resources")
        projected[gv] = {**doc, "resources": kept}
    return projected


def build_expected_api_resources(golden: dict[str, dict]) -> list[WideRow]:
    """Derives all 7 `kubectl api-resources -o wide` columns across all 14
    served group-versions independently from K3s v1.37.3 goldens
    (`api-resources-core` for core `v1`, `raw-apis-apps-v1` for `apps/v1`, and
    the frozen `golden_k3s_v1_37_3_resources.json` fixture for the remaining 12
    groups), cross-checked against K3s goldens with zero `apigen/ir` dependency."""
    # 1. Core `v1`: directly from K3s `api-resources-core` golden (all 7 columns).
    k3s_core_all = parse_wide_table(golden["api-resources-core"]["stdout"])
    k3s_core_names = {r[0] for r in k3s_core_all}
    expect(
        UNSERVED_CORE_RESOURCES <= k3s_core_names,
        f"expected unserved core resources {UNSERVED_CORE_RESOURCES} in K3s golden, got {k3s_core_names}",
    )
    core_rows = [r for r in k3s_core_all if r[0] not in UNSERVED_CORE_RESOURCES]

    # 2. `apps/v1`: directly from K3s `raw-apis-apps-v1` golden (all 7 columns).
    apps_rows = _rows_from_api_resource_list(golden["raw-apis-apps-v1"]["stdout"])

    # 3. Remaining 12 served groups: from frozen K3s v1.37.3 per-version fixture,
    #    cross-checked against every recorded K3s golden (`api-versions`,
    #    `raw-apis`, `aggregated-apis`, `api-resources-sorted`, `api-resources-cluster-rbac`).
    frozen_gvs = load_frozen_k3s_resource_lists()
    k3s_projected_versions = set(project_k3s_api_versions(golden))
    expect(
        GOLDEN_EXTRA_GROUPS <= k3s_projected_versions,
        f"frozen K3s resource groups missing from K3s api-versions golden: {sorted(GOLDEN_EXTRA_GROUPS - k3s_projected_versions)}",
    )
    # Explicitly assert the `autoscaling/v2 -> autoscaling/v1` projection is still valid in K3s goldens.
    project_k3s_raw_apis(golden)
    project_k3s_aggregated_apis(golden)

    net_headers, k3s_net_rows = parse_table(golden["api-resources-sorted"]["stdout"])
    expect(net_headers == WIDE_HEADERS[:5], f"unexpected K3s networking header: {net_headers}")
    net_rows = _rows_from_api_resource_list(frozen_gvs["networking.k8s.io/v1"])
    expect(
        [r[:5] for r in net_rows] == k3s_net_rows,
        f"frozen K3s networking.k8s.io/v1 disagreed with K3s api-resources-sorted: got {[r[:5] for r in net_rows]} want {k3s_net_rows}",
    )

    rbac_rows = _rows_from_api_resource_list(frozen_gvs["rbac.authorization.k8s.io/v1"])
    k3s_cluster_rbac = [ln.strip() for ln in golden["api-resources-cluster-rbac"]["stdout"].splitlines() if ln.strip()]
    frozen_cluster_rbac = [f"{r[0]}.rbac.authorization.k8s.io" for r in rbac_rows if r[3] == "false"]
    expect(
        frozen_cluster_rbac == k3s_cluster_rbac,
        f"frozen K3s cluster RBAC disagreed with K3s golden: got {frozen_cluster_rbac} want {k3s_cluster_rbac}",
    )

    # 4. Assemble all 14 served group-versions (core/v1 + apps/v1 + 12 frozen groups).
    combined: list[WideRow] = list(core_rows) + list(apps_rows)
    for gv in sorted(frozen_gvs):
        combined.extend(_rows_from_api_resource_list(frozen_gvs[gv]))
    for gv in sorted(RUSTKUBE_ONLY_RESOURCE_LISTS):
        combined.extend(_rows_from_api_resource_list(RUSTKUBE_ONLY_RESOURCE_LISTS[gv]))
    # `kubectl api-resources` lists each (group, resource) once, at the group's
    # preferred version (client-go ServerPreferredResources): e.g. HPA appears
    # only as autoscaling/v2 although autoscaling/v1 is served too.
    preferred = {
        grp["name"]: grp["preferredVersion"]["groupVersion"] for grp in project_k3s_raw_apis(golden)["groups"]
    }
    seen_res: set[tuple[str, str]] = set()
    deduped: list[WideRow] = []
    for row in sorted(combined, key=lambda r: r[2] != preferred.get(r[2].split("/", 1)[0] if "/" in r[2] else "", r[2])):
        key = (row[2].split("/", 1)[0] if "/" in row[2] else "", row[0])
        if key not in seen_res:
            seen_res.add(key)
            deduped.append(row)
    combined = deduped
    combined.sort(key=lambda r: ("" if "/" not in r[2] else r[2].split("/", 1)[0], r[0]))
    return combined


class Runner:
    """Executes the full discovery verification suite for one pinned kubectl slot."""

    def __init__(self, server: HarnessServer, slot: str, version: str, kubectl: Path, workdir: Path) -> None:
        self.server = server
        self.slot = slot
        self.version = version
        self.kubectl = kubectl
        self.workdir = workdir / f"kubectl-{slot}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.golden = load_golden(slot)
        self.norm = Normalizer([(server.url, "<server>"), (str(self.workdir), "<work>")])
        self.client = KubeClient(kubectl, server.kubeconfig, self.workdir, env=self._env(self.workdir / "client-home"))
        self.disco_cache = self.workdir / "shared-disco-cache"
        self.last_apis_etag = ""
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []

    def _env(self, home: Path) -> dict[str, str]:
        home.mkdir(parents=True, exist_ok=True)
        tmp = self.workdir / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        return {
            "PATH": f"{self.kubectl.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "TMPDIR": str(tmp),
            "KUBECONFIG": str(self.server.kubeconfig),
        }

    def run_kubectl(self, *args: str, cache_dir: Path | None = None, timeout: float = 30) -> subprocess.CompletedProcess[str]:
        home = self.workdir / "isolated-home"
        cmd = [str(self.kubectl), f"--kubeconfig={self.server.kubeconfig}"]
        if cache_dir is not None:
            cmd.append(f"--cache-dir={cache_dir}")
        else:
            # Isolated per-call cache dir unless the test explicitly shares one.
            isolated_cache = Path(tempfile.mkdtemp(prefix="kc-", dir=self.workdir))
            cmd.append(f"--cache-dir={isolated_cache}")
        cmd.extend(args)
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=self._env(home))

    def _assert_golden_stdout(self, golden_id: str, actual_stdout: object, label: str) -> None:
        exp = self.golden[golden_id]["stdout"]
        if isinstance(exp, str) and isinstance(actual_stdout, str):
            norm_act = self.norm.text(actual_stdout)
            if norm_act != exp:
                # Use unified diff for clear diagnostics.
                fake_exp = {"status": "pass", "kind": "kubectl", "compare": "stdout", "rc": 0, "stdout": exp, "checks": []}
                fake_act = {"status": "pass", "kind": "kubectl", "compare": "stdout", "rc": 0, "stdout": norm_act, "checks": []}
                diffs = diff_step(fake_exp, fake_act)
                raise AssertionError(f"{label} differed from K3s golden [{golden_id}]:\n" + "\n".join(diffs[:30]))
        else:
            if actual_stdout != exp:
                raise AssertionError(
                    f"{label} differed from K3s golden [{golden_id}]:\n"
                    f"expected={json.dumps(exp, sort_keys=True)}\n"
                    f"actual  ={json.dumps(actual_stdout, sort_keys=True)}"
                )

    def check(self, name: str, fn) -> None:
        t0 = time.monotonic()
        try:
            detail = fn()
            dt_ms = int((time.monotonic() - t0) * 1000)
            self.passed += 1
            suffix = f" ({detail})" if detail else ""
            print(f"  [PASS] kubectl-{self.slot} ({self.version}) {name}{suffix} [{dt_ms}ms]")
        except Exception as e:  # noqa: BLE001
            dt_ms = int((time.monotonic() - t0) * 1000)
            self.failed += 1
            msg = f"kubectl-{self.slot} ({self.version}) {name}: {e}"
            self.failures.append(msg)
            print(f"  [FAIL] {msg} [{dt_ms}ms]", file=sys.stderr)

    # ---- Test cases --------------------------------------------------------

    def test_01_version_json_and_text(self) -> str:
        r = self.run_kubectl("version", "-o", "json")
        expect(r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}")
        doc = json.loads(r.stdout)
        cv, sv = doc["clientVersion"], doc["serverVersion"]
        expect(cv["gitVersion"] == self.version, f"client gitVersion {cv['gitVersion']} != {self.version}")
        expect(sv["major"] == "1", f"server major {sv['major']}")
        expect(sv["minor"] == "37", f"server minor {sv['minor']}")
        expect(sv["gitVersion"] == "v1.37.3", f"server gitVersion {sv['gitVersion']}")
        expect(sv["emulationMajor"] == "1" and sv["emulationMinor"] == "37", f"emulation {sv}")
        expect(sv["minCompatibilityMajor"] == "1" and sv["minCompatibilityMinor"] == "36", f"minCompat {sv}")
        self._assert_golden_stdout("version-json", _version(doc), "version -o json")

        rt = self.run_kubectl("version")
        expect(rt.returncode == 0, f"version text rc={rt.returncode} stderr={rt.stderr}")
        expect("Client Version:" in rt.stdout and "Server Version:" in rt.stdout, rt.stdout)
        return f"client={cv['gitVersion']} server={sv['gitVersion']}"

    def test_02_api_versions(self) -> str:
        r = self.run_kubectl("api-versions")
        expect(r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}")
        got = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
        want = project_k3s_api_versions(self.golden)
        expect(got == want, f"api-versions mismatch vs projected K3s golden: expected {want}, got {got}")
        return f"{len(got)} group-versions exact vs K3s"

    def test_03_api_resources_all_served_groups(self) -> str:
        # Full 7-column table across all 14 served group-versions derived
        # independently from K3s v1.37.3 goldens + frozen per-version fixture.
        expected_rows = build_expected_api_resources(self.golden)
        r = self.run_kubectl("api-resources", "-o", "wide")
        expect(r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}")
        rows = parse_wide_table(r.stdout)
        expect(
            rows == expected_rows,
            f"api-resources -o wide mismatch:\n"
            f"  missing: {sorted(set(expected_rows) - set(rows))}\n"
            f"  extra:   {sorted(set(rows) - set(expected_rows))}\n"
            f"  order_equal={rows == expected_rows}",
        )
        got_gvs = {row[2] for row in rows}
        want_gvs = {row[2] for row in expected_rows}
        expect(
            got_gvs == want_gvs and want_gvs <= ALL_SERVED_API_VERSIONS,
            f"served APIVERSION column mismatch: got {sorted(got_gvs)} want {sorted(want_gvs)}",
        )

        # Row-for-row exact comparison against K3s v1.37.3 golden for served core/v1 resources.
        r_core = self.run_kubectl("api-resources", "--api-group=", "-o", "wide")
        expect(r_core.returncode == 0, r_core.stderr)
        core_rows = parse_wide_table(r_core.stdout)
        k3s_core_rows = {row[0]: row for row in parse_wide_table(self.golden["api-resources-core"]["stdout"])}
        for row in core_rows:
            expect(row[0] in k3s_core_rows, f"core resource {row[0]} not in K3s golden")
            expect(row == k3s_core_rows[row[0]], f"core resource {row[0]} mismatch vs K3s: got {row} want {k3s_core_rows[row[0]]}")

        # Exact K3s golden matches for served named groups.
        r_apps = self.run_kubectl("api-resources", "--api-group=apps", "-o", "name")
        expect(r_apps.returncode == 0, r_apps.stderr)
        self._assert_golden_stdout("api-resources-apps", r_apps.stdout, "api-resources apps")

        r_rbac = self.run_kubectl("api-resources", "--namespaced=false", "--api-group=rbac.authorization.k8s.io", "-o", "name")
        expect(r_rbac.returncode == 0, r_rbac.stderr)
        self._assert_golden_stdout("api-resources-cluster-rbac", r_rbac.stdout, "api-resources cluster rbac")

        r_net = self.run_kubectl("api-resources", "--api-group=networking.k8s.io", "--sort-by=name")
        expect(r_net.returncode == 0, r_net.stderr)
        self._assert_golden_stdout("api-resources-sorted", r_net.stdout, "api-resources networking sorted")

        # Categories=all derived programmatically from the expected 7-column rows.
        r_all = self.run_kubectl("api-resources", "--categories=all", "-o", "name")
        expect(r_all.returncode == 0, r_all.stderr)
        got_all = sorted(ln.strip() for ln in r_all.stdout.splitlines() if ln.strip())
        want_all = sorted(
            row[0] if "/" not in row[2] else f"{row[0]}.{row[2].split('/', 1)[0]}"
            for row in expected_rows
            if "all" in row[6].split(",")
        )
        expect(got_all == want_all, f"categories=all: got {got_all} want {want_all}")

        r_verbs = self.run_kubectl("api-resources", "--verbs=list,watch", "--api-group=apps", "-o", "name")
        expect(r_verbs.returncode == 0, r_verbs.stderr)
        expect("deployments.apps" in r_verbs.stdout and "statefulsets.apps" in r_verbs.stdout, r_verbs.stdout)
        return f"{len(rows)} resources across {len(got_gvs)} groups exact vs K3s goldens"

    def test_04_explain_pods_via_openapi_v3(self) -> str:
        self.server.clear_requests()
        r = self.run_kubectl("explain", "pods", "-v=6")
        expect(r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}")
        for tok in ("KIND:       Pod", "VERSION:    v1", "apiVersion", "kind", "metadata", "<ObjectMeta>", "spec", "<PodSpec>", "status", "<PodStatus>"):
            expect(tok in r.stdout, f"missing {tok!r} in explain pods")
        expect("/openapi/v3" in r.stderr and "/openapi/v3/api/v1?hash=" in r.stderr, f"kubectl -v=6 did not show OpenAPI v3: {r.stderr}")
        expect("/openapi/v2" not in r.stderr, f"unexpected OpenAPI v2 fallback: {r.stderr}")
        reqs = self.server.get_requests()
        expect(any(q["target"].startswith("/openapi/v3?") and q["status"] == 200 for q in reqs), f"missing /openapi/v3 index request: {reqs}")
        expect(any(q["target"].startswith("/openapi/v3/api/v1?hash=") and q["status"] == 200 for q in reqs), f"missing /openapi/v3/api/v1 request: {reqs}")
        expect(not any(q["target"].startswith("/openapi/v2") for q in reqs), f"unexpected server /openapi/v2 request: {reqs}")
        return "OpenAPI v3 verified via -v=6 + server log"

    def test_05_explain_deployments_containers_via_openapi_v3(self) -> str:
        self.server.clear_requests()
        r = self.run_kubectl("explain", "deployments.spec.template.spec.containers", "-v=6")
        expect(r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}")
        for tok in (
            "GROUP:      apps",
            "KIND:       Deployment",
            "VERSION:    v1",
            "FIELD: containers <[]Container>",
            "name\t<string> -required-",
            "image\t<string>",
            "command\t<[]string>",
            "args\t<[]string>",
            "env\t<[]EnvVar>",
            "ports\t<[]ContainerPort>",
            "resources\t<ResourceRequirements>",
            "volumeMounts\t<[]VolumeMount>",
        ):
            expect(tok in r.stdout, f"missing {tok!r} in explain deployments.spec.template.spec.containers")
        expect("/openapi/v3/apis/apps/v1?hash=" in r.stderr, f"missing apps/v1 OpenAPI v3 fetch in stderr: {r.stderr}")
        reqs = self.server.get_requests()
        expect(any(q["target"].startswith("/openapi/v3/apis/apps/v1?hash=") and q["status"] == 200 for q in reqs), reqs)
        expect(not any(q["target"].startswith("/openapi/v2") for q in reqs), reqs)
        return f"{len(r.stdout)}B via /openapi/v3/apis/apps/v1"

    def test_06_explain_pods_recursive_via_openapi_v3(self) -> str:
        self.server.clear_requests()
        r = self.run_kubectl("explain", "pods", "--recursive", "-v=6")
        expect(r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}")
        for tok in (
            "KIND:       Pod",
            "VERSION:    v1",
            "ownerReferences\t<[]OwnerReference>",
            "containers\t<[]Container> -required-",
            "containerPort\t<integer> -required-",
            "volumes\t<[]Volume>",
            "containerStatuses\t<[]ContainerStatus>",
        ):
            expect(tok in r.stdout, f"missing {tok!r} in explain pods --recursive")
        expect("/openapi/v3/api/v1?hash=" in r.stderr, r.stderr)
        reqs = self.server.get_requests()
        expect(any(q["target"].startswith("/openapi/v3/api/v1?hash=") and q["status"] == 200 for q in reqs), reqs)
        expect(not any(q["target"].startswith("/openapi/v2") for q in reqs), reqs)
        return f"{len(r.stdout.splitlines())} lines via OpenAPI v3"

    def test_07_explain_golden_and_all_served_groups(self) -> str:
        r_cm = self.run_kubectl("explain", "configmap")
        expect(r_cm.returncode == 0, r_cm.stderr)
        self._assert_golden_stdout("explain-configmap", r_cm.stdout, "explain configmap")

        r_cmr = self.run_kubectl("explain", "configmap", "--recursive")
        expect(r_cmr.returncode == 0, r_cmr.stderr)
        self._assert_golden_stdout("explain-recursive", r_cmr.stdout, "explain configmap --recursive")

        r_strat = self.run_kubectl("explain", "deployment.spec.strategy")
        expect(r_strat.returncode == 0, r_strat.stderr)
        for tok in ("GROUP:      apps", "KIND:       Deployment", "FIELD: strategy <DeploymentStrategy>", "rollingUpdate", "type"):
            expect(tok in r_strat.stdout, f"missing {tok!r} in explain deployment.spec.strategy")

        for res_name, expect_kind in [
            ("services", "KIND:       Service"),
            ("leases", "KIND:       Lease"),
            ("endpointslices", "KIND:       EndpointSlice"),
            ("clusterroles", "KIND:       ClusterRole"),
            ("networkpolicies", "KIND:       NetworkPolicy"),
            ("poddisruptionbudgets", "KIND:       PodDisruptionBudget"),
            ("priorityclasses", "KIND:       PriorityClass"),
            ("horizontalpodautoscalers", "KIND:       HorizontalPodAutoscaler"),
        ]:
            rx = self.run_kubectl("explain", res_name)
            expect(rx.returncode == 0, f"explain {res_name} failed: {rx.stderr}")
            expect(expect_kind in rx.stdout, f"explain {res_name} missing {expect_kind}: {rx.stdout[:300]}")

        r_bad = self.run_kubectl("explain", "nosuchkind")
        expect(r_bad.returncode == 1, f"expected rc=1 for nosuchkind, got {r_bad.returncode}")
        expect(
            r_bad.stderr == self.golden["explain-unknown"]["stderr"],
            f"explain nosuchkind stderr mismatch: got {r_bad.stderr!r} want {self.golden['explain-unknown']['stderr']!r}",
        )
        return "configmap + recursive byte-exact vs K3s, 8 other groups + unknown kind OK"

    def test_08_explain_openapiv2_protobuf(self) -> str:
        self.server.clear_requests()
        r = self.run_kubectl("explain", "pods", "--output=plaintext-openapiv2", "-v=6")
        expect(r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}")
        for tok in ("KIND:     Pod", "VERSION:  v1", "spec", "status", "metadata"):
            expect(tok in r.stdout, f"missing {tok!r} in plaintext-openapiv2 output: {r.stdout[:300]}")
        reqs = self.server.get_requests()
        v2_reqs = [q for q in reqs if q["target"].startswith("/openapi/v2")]
        expect(len(v2_reqs) == 1, f"expected 1 /openapi/v2 request, got {v2_reqs}")
        q = v2_reqs[0]
        expect(q["status"] == 200, q)
        expect(q["content_type"] == OPENAPI_V2_PB_SERVED, q)
        expect(q["content_encoding"] == "gzip", q)
        expect(q["etag"].endswith('-gzip"'), q)
        return "gnostic protobuf + gzip decoded cleanly"

    def test_09_discovery_cache_revalidation_etag_304(self) -> str:
        cdir = self.disco_cache

        # Run 1 (cold): 200 OK on /api and /apis with strong ETags.
        self.server.clear_requests()
        r1 = self.run_kubectl("api-resources", "-v=8", cache_dir=cdir)
        expect(r1.returncode == 0, r1.stderr)
        reqs1 = self.server.get_requests()
        api1 = [q for q in reqs1 if q["target"].startswith("/api?")]
        apis1 = [q for q in reqs1 if q["target"].startswith("/apis?")]
        expect(len(api1) == 1 and api1[0]["status"] == 200 and api1[0]["etag"] and not api1[0]["if_none_match"], api1)
        expect(len(apis1) == 1 and apis1[0]["status"] == 200 and apis1[0]["etag"] and not apis1[0]["if_none_match"], apis1)
        expect(api1[0]["content_type"] == AGG_ACCEPT, api1)
        expect(apis1[0]["content_type"] == AGG_ACCEPT, apis1)
        etag_api = api1[0]["etag"]
        etag_apis = apis1[0]["etag"]
        self.last_apis_etag = etag_apis

        # Run 2 (shared --cache-dir): kubectl sends If-None-Match -> server returns 304 Not Modified!
        self.server.clear_requests()
        r2 = self.run_kubectl("api-resources", "-v=8", cache_dir=cdir)
        expect(r2.returncode == 0, r2.stderr)
        expect(r2.stdout == r1.stdout, "run 2 api-resources output differed from run 1")
        expect("X-From-Cache: 1" in r2.stderr, f"expected X-From-Cache: 1 in kubectl -v=8 stderr:\n{r2.stderr}")
        reqs2 = self.server.get_requests()
        api2 = [q for q in reqs2 if q["target"].startswith("/api?")]
        apis2 = [q for q in reqs2 if q["target"].startswith("/apis?")]
        expect(len(api2) == 1 and api2[0]["status"] == 304 and api2[0]["if_none_match"] == etag_api, api2)
        expect(len(apis2) == 1 and apis2[0]["status"] == 304 and apis2[0]["if_none_match"] == etag_apis, apis2)

        # Run 3 (--cached): offline disk cache -> 0 server requests!
        self.server.clear_requests()
        r3 = self.run_kubectl("api-resources", "--cached", "--api-group=apps", "-o", "name", "-v=6", cache_dir=cdir)
        expect(r3.returncode == 0, r3.stderr)
        self._assert_golden_stdout("disco-cache-warm", r3.stdout, "disco-cache-warm")
        reqs3 = self.server.get_requests()
        expect(reqs3 == [], f"expected 0 server requests on --cached, got {reqs3}")
        return "/api 304, /apis 304, --cached 0 reqs"

    def test_10_openapi_cache_revalidation_etag_304(self) -> str:
        cdir = self.workdir / "shared-openapi-cache"

        # OpenAPI v3 cold run.
        self.server.clear_requests()
        r1 = self.run_kubectl("explain", "pods", "-v=8", cache_dir=cdir)
        expect(r1.returncode == 0, r1.stderr)
        reqs1 = self.server.get_requests()
        idx1 = [q for q in reqs1 if q["target"].startswith("/openapi/v3?")]
        doc1 = [q for q in reqs1 if q["target"].startswith("/openapi/v3/api/v1?hash=")]
        expect(len(idx1) == 1 and idx1[0]["status"] == 200 and idx1[0]["etag"], idx1)
        expect(len(doc1) == 1 and doc1[0]["status"] == 200 and doc1[0]["cache_control"] == "public, immutable", doc1)
        etag_v3_idx = idx1[0]["etag"]

        # OpenAPI v3 warm run: /openapi/v3 revalidates with If-None-Match -> 304;
        # /openapi/v3/api/v1?hash=... hits immutable cache with 0 server requests!
        self.server.clear_requests()
        r2 = self.run_kubectl("explain", "pods", "-v=8", cache_dir=cdir)
        expect(r2.returncode == 0, r2.stderr)
        expect(r2.stdout == r1.stdout, "warm explain pods stdout differed from cold run")
        expect("X-From-Cache: 1" in r2.stderr, r2.stderr)
        reqs2 = self.server.get_requests()
        idx2 = [q for q in reqs2 if q["target"].startswith("/openapi/v3?")]
        doc2 = [q for q in reqs2 if q["target"].startswith("/openapi/v3/api/v1")]
        expect(len(idx2) == 1 and idx2[0]["status"] == 304 and idx2[0]["if_none_match"] == etag_v3_idx, idx2)
        expect(doc2 == [], f"expected 0 server requests for immutable ?hash= doc, got {doc2}")

        # OpenAPI v2 protobuf+gzip cold + warm run: If-None-Match with -gzip ETag -> 304!
        self.server.clear_requests()
        rv1 = self.run_kubectl("explain", "pods", "--output=plaintext-openapiv2", "-v=8", cache_dir=cdir)
        expect(rv1.returncode == 0, rv1.stderr)
        v2_1 = [q for q in self.server.get_requests() if q["target"].startswith("/openapi/v2")]
        expect(len(v2_1) == 1 and v2_1[0]["status"] == 200 and v2_1[0]["etag"].endswith('-gzip"'), v2_1)
        etag_v2 = v2_1[0]["etag"]

        self.server.clear_requests()
        rv2 = self.run_kubectl("explain", "pods", "--output=plaintext-openapiv2", "-v=8", cache_dir=cdir)
        expect(rv2.returncode == 0, rv2.stderr)
        expect(rv2.stdout == rv1.stdout, "warm openapiv2 explain stdout differed from cold run")
        expect("X-From-Cache: 1" in rv2.stderr, rv2.stderr)
        v2_2 = [q for q in self.server.get_requests() if q["target"].startswith("/openapi/v2")]
        expect(len(v2_2) == 1 and v2_2[0]["status"] == 304 and v2_2[0]["if_none_match"] == etag_v2, v2_2)
        return "/openapi/v3 304 + immutable hit, /openapi/v2 gzip 304"

    def test_11_live_catalog_rotation_invalidates_etag(self) -> str:
        cdir = self.disco_cache
        old_etag = self.last_apis_etag
        expect(bool(old_etag), "test_09 must populate last_apis_etag before test_11")
        self.server.admin_request("POST", "/catalog/install-demo")
        try:
            # Stale cached ETag must return 200 with a rotated ETag and expose the new resource.
            self.server.clear_requests()
            r1 = self.run_kubectl("api-resources", "--api-group=discovery-demo.rustkube.dev", "-o", "name", cache_dir=cdir)
            expect(r1.returncode == 0, r1.stderr)
            expect(r1.stdout == "widgets.discovery-demo.rustkube.dev\n", f"got {r1.stdout!r}")
            apis1 = [q for q in self.server.get_requests() if q["target"].startswith("/apis?")]
            expect(len(apis1) == 1 and apis1[0]["status"] == 200 and apis1[0]["if_none_match"] == old_etag, apis1)
            new_etag = apis1[0]["etag"]
            expect(bool(new_etag) and new_etag != old_etag, "ETag did not rotate after catalog change")

            # Next call revalidates against the rotated ETag -> 304!
            self.server.clear_requests()
            r2 = self.run_kubectl("api-resources", "--api-group=discovery-demo.rustkube.dev", "-o", "name", cache_dir=cdir)
            expect(r2.returncode == 0, r2.stderr)
            expect(r2.stdout == "widgets.discovery-demo.rustkube.dev\n", f"got {r2.stdout!r}")
            apis2 = [q for q in self.server.get_requests() if q["target"].startswith("/apis?")]
            expect(len(apis2) == 1 and apis2[0]["status"] == 304 and apis2[0]["if_none_match"] == new_etag, apis2)
        finally:
            self.server.admin_request("POST", "/catalog/uninstall-demo")
        return "200 on rotated ETag -> 304 on re-check"

    def test_12_raw_discovery_and_wire_negotiation(self) -> str:
        # Exact K3s golden matches on raw discovery across all 14 served group-versions.
        r_api = self.run_kubectl("get", "--raw", "/api")
        expect(r_api.returncode == 0, r_api.stderr)
        raw_api = json.loads(r_api.stdout)
        expect("apiVersion" not in raw_api, f"/api must omit apiVersion: {raw_api}")
        raw_api.pop("serverAddressByClientCIDRs", None)
        self._assert_golden_stdout("raw-api", raw_api, "raw /api")

        r_apis = self.run_kubectl("get", "--raw", "/apis")
        expect(r_apis.returncode == 0, r_apis.stderr)
        raw_apis = json.loads(r_apis.stdout)
        exp_raw_apis = project_k3s_raw_apis(self.golden)
        expect(
            raw_apis == exp_raw_apis,
            f"raw /apis differed from projected K3s golden:\n"
            f"expected={json.dumps(exp_raw_apis, sort_keys=True)}\n"
            f"actual  ={json.dumps(raw_apis, sort_keys=True)}",
        )

        r_apps = self.run_kubectl("get", "--raw", "/apis/apps")
        expect(r_apps.returncode == 0, r_apps.stderr)
        self._assert_golden_stdout("raw-apis-apps", json.loads(r_apps.stdout), "raw /apis/apps")

        r_apps_v1 = self.run_kubectl("get", "--raw", "/apis/apps/v1")
        expect(r_apps_v1.returncode == 0, r_apps_v1.stderr)
        self._assert_golden_stdout("raw-apis-apps-v1", json.loads(r_apps_v1.stdout), "raw /apis/apps/v1")

        # Verify all 12 remaining served `/apis/{group}/{version}` `APIResourceList`
        # endpoints (including subresources) against the frozen K3s v1.37.3 fixture.
        for gv, exp_doc in sorted({**load_frozen_k3s_resource_lists(), **RUSTKUBE_ONLY_RESOURCE_LISTS}.items()):
            r_gv = self.run_kubectl("get", "--raw", f"/apis/{gv}")
            expect(r_gv.returncode == 0, f"raw /apis/{gv} failed: {r_gv.stderr}")
            got_doc = json.loads(r_gv.stdout)
            expect(got_doc.get("kind") == exp_doc["kind"], f"/apis/{gv} kind: {got_doc.get('kind')!r}")
            expect(got_doc.get("apiVersion") == exp_doc["apiVersion"], f"/apis/{gv} apiVersion: {got_doc.get('apiVersion')!r}")
            expect(got_doc.get("groupVersion") == exp_doc["groupVersion"], f"/apis/{gv} groupVersion: {got_doc.get('groupVersion')!r}")
            normalized_res: list[dict] = []
            for entry in got_doc.get("resources", []):
                cleaned = dict(entry)
                if "/" in entry["name"]:
                    expect("storageVersionHash" not in entry, f"/apis/{gv} subresource {entry['name']} has storageVersionHash")
                else:
                    svh = cleaned.pop("storageVersionHash", "")
                    expect(isinstance(svh, str) and bool(svh), f"/apis/{gv} resource {entry['name']} missing storageVersionHash")
                normalized_res.append(cleaned)
            expect(
                normalized_res == exp_doc["resources"],
                f"raw /apis/{gv} differed from frozen K3s v1.37.3 golden:\n"
                f"expected={json.dumps(exp_doc['resources'], sort_keys=True)}\n"
                f"actual  ={json.dumps(normalized_res, sort_keys=True)}",
            )

        r_core_v1 = self.run_kubectl("get", "--raw", "/api/v1")
        expect(r_core_v1.returncode == 0, r_core_v1.stderr)
        core_v1 = json.loads(r_core_v1.stdout)
        expect("apiVersion" not in core_v1, f"/api/v1 must omit apiVersion: {core_v1}")
        k3s_core_v1 = self.golden["raw-api-v1-resources"]["stdout"]
        k3s_core_top = {
            r["name"]: r
            for r in k3s_core_v1["resources"]
            if "/" not in r["name"] and r["name"] not in UNSERVED_CORE_RESOURCES
        }
        got_core_top = {r["name"]: r for r in core_v1["resources"] if "/" not in r["name"]}
        expect(
            got_core_top == k3s_core_top,
            f"/api/v1 top-level resources differed from K3s raw-api-v1-resources golden:\n"
            f"  missing={sorted(set(k3s_core_top) - set(got_core_top))}\n"
            f"  extra={sorted(set(got_core_top) - set(k3s_core_top))}",
        )
        res_names = {r["name"] for r in core_v1["resources"]}
        for required in ("pods", "pods/status", "pods/binding", "pods/eviction", "namespaces/finalize", "configmaps"):
            expect(required in res_names, f"/api/v1 missing {required}")

        r_v3_idx = self.run_kubectl("get", "--raw", "/openapi/v3")
        expect(r_v3_idx.returncode == 0, r_v3_idx.stderr)
        v3_idx_doc = json.loads(r_v3_idx.stdout)
        got_v3_paths = _openapi_paths(v3_idx_doc)
        want_v3_paths = project_k3s_openapi_v3_index(self.golden)
        expect(got_v3_paths == want_v3_paths, f"/openapi/v3 paths mismatch vs K3s: got {got_v3_paths} want {want_v3_paths}")

        r_v3_core = self.run_kubectl("get", "--raw", "/openapi/v3/api/v1")
        expect(r_v3_core.returncode == 0, r_v3_core.stderr)
        self._assert_golden_stdout("openapi-v3-core", _configmap_schema(json.loads(r_v3_core.stdout)), "openapi v3 ConfigMap")

        # Direct HTTPS checks: aggregated JSON (compared against projected K3s goldens)
        # & protobuf 200 -> 304 -> stale 200, OpenAPI v2 JSON & protobuf 200 -> 304,
        # OpenAPI v3 protobuf + stale ?hash= 301, 406.
        for path in ("/api", "/apis"):
            for accept in (AGG_ACCEPT, AGG_PROTO_ACCEPT):
                r = self.client.request("GET", path, headers={"Accept": accept})
                expect(r.data["status"] == 200, (path, accept, r.data))
                expect(r.headers.get("content-type") == accept, (path, accept, r.headers))
                if accept == AGG_ACCEPT:
                    filtered = _agg_filter(r.data)
                    exp_agg = self.golden["aggregated-api"]["stdout"] if path == "/api" else project_k3s_aggregated_apis(self.golden)
                    expect(
                        filtered["status"] == exp_agg["status"] and filtered["body"] == exp_agg["body"],
                        f"aggregated {path} body differed from projected K3s golden:\n"
                        f"expected={json.dumps(exp_agg['body'], sort_keys=True)}\n"
                        f"actual  ={json.dumps(filtered['body'], sort_keys=True)}",
                    )
                    for hname in ("cache-control", "content-type"):
                        expect(
                            filtered["headers"].get(hname) == exp_agg["headers"].get(hname),
                            f"aggregated {path} header {hname}: got {filtered['headers'].get(hname)!r} want {exp_agg['headers'].get(hname)!r}",
                        )
                    vary_tokens = {tok.strip().lower() for tok in filtered["headers"].get("vary", "").split(",") if tok.strip()}
                    expect("accept" in vary_tokens, f"aggregated {path} Vary missing Accept: {filtered['headers'].get('vary')!r}")
                etag = r.headers["etag"]
                r304 = self.client.request("GET", path, headers={"Accept": accept, "If-None-Match": etag})
                expect(r304.data["status"] == 304, (path, accept, r304.data))
                rstale = self.client.request("GET", path, headers={"Accept": accept, "If-None-Match": '"stale"'})
                expect(rstale.data["status"] == 200, (path, accept, rstale.data))

        for accept, want_ct in (("application/json", "application/json"), (OPENAPI_V2_PB, OPENAPI_V2_PB_SERVED)):
            r = self.client.request("GET", "/openapi/v2", headers={"Accept": accept})
            expect(r.data["status"] == 200 and r.headers.get("content-type") == want_ct, (accept, r.headers))
            if accept == OPENAPI_V2_PB:
                defs = r.data["body"]["openapi"]["definitions"]
                expect("io.k8s.api.core.v1.ConfigMap" in defs, "ConfigMap missing from v2 protobuf")
            r304 = self.client.request("GET", "/openapi/v2", headers={"Accept": accept, "If-None-Match": r.headers["etag"]})
            expect(r304.data["status"] == 304, (accept, r304.data))

        rv3_pb = self.client.request("GET", "/openapi/v3/apis/apps/v1", headers={"Accept": OPENAPI_V3_PB})
        expect(rv3_pb.data["status"] == 200 and rv3_pb.headers.get("content-type") == OPENAPI_V3_PB_SERVED, rv3_pb.headers)
        expect(bool(rv3_pb.raw) and len(rv3_pb.raw) > 1000, f"unexpected v3 protobuf body length: {len(rv3_pb.raw or b'')}")

        r301 = self.client.request("GET", "/openapi/v3/apis/apps/v1?hash=DEADBEEF", headers={"Accept": "application/json"})
        expect(r301.data["status"] == 301 and r301.headers.get("location", "").startswith("/openapi/v3/apis/apps/v1?hash="), r301.headers)

        r406 = self.client.request("GET", "/apis", headers={"Accept": "text/html"})
        expect(r406.data["status"] == 406, r406.data)
        return "raw+agg+v3-index K3s goldens + agg PB + v2/v3 PB + 301 + 406"

    def run_all(self) -> bool:
        tests = [
            ("version-json-and-text", self.test_01_version_json_and_text),
            ("api-versions", self.test_02_api_versions),
            ("api-resources-all-served-groups", self.test_03_api_resources_all_served_groups),
            ("explain-pods-openapi-v3", self.test_04_explain_pods_via_openapi_v3),
            ("explain-deployment-containers-openapi-v3", self.test_05_explain_deployments_containers_via_openapi_v3),
            ("explain-pods-recursive-openapi-v3", self.test_06_explain_pods_recursive_via_openapi_v3),
            ("explain-golden-and-all-groups", self.test_07_explain_golden_and_all_served_groups),
            ("explain-openapiv2-protobuf", self.test_08_explain_openapiv2_protobuf),
            ("discovery-cache-etag-304", self.test_09_discovery_cache_revalidation_etag_304),
            ("openapi-cache-etag-304", self.test_10_openapi_cache_revalidation_etag_304),
            ("live-catalog-etag-rotation", self.test_11_live_catalog_rotation_invalidates_etag),
            ("raw-discovery-and-wire-negotiation", self.test_12_raw_discovery_and_wire_negotiation),
        ]
        for name, fn in tests:
            self.check(name, fn)
        return self.failed == 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RustKube Phase-1 test-kubectl-discovery gate")
    ap.add_argument("--harness-bin", required=True, help="Path to built rk-apiserver client_go_harness binary")
    ap.add_argument("--kubectl", help="Comma-separated kubectl minor slots (default: all pinned in versions.json)")
    ap.add_argument("--cache-dir", default=str(skew_install.default_cache_dir()), help="Pinned binary cache directory")
    args = ap.parse_args(argv)

    versions = skew_install.load_versions()
    slots = args.kubectl.split(",") if args.kubectl else list(versions["kubectl"])
    bad = [s for s in slots if s not in versions["kubectl"]]
    if bad:
        raise SystemExit(f"unknown kubectl slot(s) {bad}; pinned: {', '.join(versions['kubectl'])}")

    cache = Path(args.cache_dir)
    bins = {s: (versions["kubectl"][s]["version"], skew_install.resolve(cache, "kubectl", s)) for s in slots}

    total_pass = 0
    total_fail = 0
    all_failures: list[str] = []
    t0 = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="rk-kubectl-discovery-") as td:
        workdir = Path(td)
        with HarnessServer(Path(args.harness_bin), workdir) as server:
            print(f"==> [test-kubectl-discovery] live rk-apiserver ready at {server.url}")
            for slot in slots:
                ver, kbin = bins[slot]
                print(f"==> [test-kubectl-discovery] testing kubectl {slot} ({ver})")
                runner = Runner(server, slot, ver, kbin, workdir)
                runner.run_all()
                total_pass += runner.passed
                total_fail += runner.failed
                all_failures.extend(runner.failures)

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}" for s in slots)
    print(f"==> [test-kubectl-discovery] summary: {total_pass} passed, {total_fail} failed ({elapsed}s) [{tested}]")
    if all_failures:
        print("FAILURES:", file=sys.stderr)
        for f in all_failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
