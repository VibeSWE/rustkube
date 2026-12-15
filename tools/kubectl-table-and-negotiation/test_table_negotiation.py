#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-table-and-negotiation`: live unmodified
`kubectl` (v1.36 / v1.37 / v1.38 skew matrix) server-side `Table` printing
parity with K3s / Kubernetes v1.37.3 across all 35 Phase-1 kinds (including
`-o wide`), `PartialObjectMetadata(List)`, JSON/Protobuf/gzip content
negotiation, `406 Not Acceptable` / `415 Unsupported Media Type`, and the
registered `table-and-negotiation` skew-harness group against live HTTPS
`rk-apiserver`.

Executes BOTH:
  1. Targeted exit-criteria E2E tests across every selected pinned `kubectl`
     slot (`1.36`, `1.37`, `1.38`), verifying:
       - `as=Table` column definitions & priorities + live `kubectl get` /
         `kubectl get -o wide` across all 35 built-in Phase-1 kinds,
       - `includeObject=Metadata|None|Object|Bogus(400)` and `meta.k8s.io/v1beta1`,
       - `PartialObjectMetadata` & `PartialObjectMetadataList` (JSON & Protobuf,
         strict zero leak of `spec`/`data`/`status`, plus 406 on verb mismatch),
       - Protobuf (`k8s\\0` magic, `runtime.Unknown`, decoded objects/lists),
         RFC 7231 quality-weight negotiation, `Accept-Encoding: gzip` (>= 128 KiB
         compressed with `1f 8b` magic + `Vary: Accept-Encoding`; < 128 KiB and
         `gzip;q=0` uncompressed), `406 Not Acceptable` matrix, and `415`,
       - `kubectl get -o json|yaml|name|wide|custom-columns=...`, `--no-headers`,
         `--show-labels`, `-L`, and `kubectl get --raw`.
  2. The repository's registered `GROUPS["table-and-negotiation"]` capability
     group (`--profile apiserver`, all 43 Phase-1 apiserver built-in steps)
     verbatim across every selected slot with 0 skips and exact 1-to-1 step-ID
     accounting.
"""

from __future__ import annotations

import argparse
import dataclasses
import gzip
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

sys.path.insert(0, str(SKEW_DIR))
from skewharness import install as skew_install  # noqa: E402
from skewharness import proto as skew_proto  # noqa: E402
from skewharness.cli import (  # noqa: E402
    Interrupted,
    RunOwner,
    SignalGuard,
    _server_facts,
    base_env,
    execute_plan,
    overall_status,
    render_table,
)
from skewharness.dsl import NODES  # noqa: E402
from skewharness.groups import GROUPS  # noqa: E402
from skewharness.kube import KubeClient  # noqa: E402
from skewharness.util import (  # noqa: E402
    kill_children,
    kill_process_group,
    run_in_group,
)

DEFAULT_STARTUP_TIMEOUT_S = 30.0

CT_JSON = "application/json"
CT_YAML = "application/yaml"
CT_PB = "application/vnd.kubernetes.protobuf"
ACCEPT_TABLE_V1 = "application/json;as=Table;v=v1;g=meta.k8s.io"
ACCEPT_TABLE_V1BETA1 = "application/json;as=Table;v=v1beta1;g=meta.k8s.io"
ACCEPT_POM_JSON = "application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io"
ACCEPT_POML_JSON = "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io"
ACCEPT_POM_PB = "application/vnd.kubernetes.protobuf;as=PartialObjectMetadata;v=v1;g=meta.k8s.io"
ACCEPT_POML_PB = "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io"

# Phase-2 `rk-crd` steps inside `GROUPS["table-and-negotiation"]`
# (`apiextensions.k8s.io/v1` CustomResourceDefinition is a Phase-2 deliverable).
PHASE2_CRD_STEPS: frozenset[str] = frozenset(
    {
        "crd-create",
        "crd-established",
        "crd-served",
        "mk-widget",
        "table-crd-columns",
        "table-crd-shortname",
        "as-table-crd",
        "as-pom-crd",
        "protobuf-crd-fallback-json",
        "protobuf-crd-406",
    }
)

# Full-cluster (`requires=NODES`) steps inside `GROUPS["table-and-negotiation"]`
# that depend on a running kubelet to drive a Pod Ready and register a host Node.
# Pod and Node Table columns + `-o wide` rendering are still verified directly in
# `Runner.test_01_table_columns_all_phase1_kinds` using patched live Pod/Node objects.
FULL_CLUSTER_NODES_STEPS: frozenset[str] = frozenset(
    {
        "mk-pod",
        "tp1-ready",
        "table-pod-wide",
        "as-table-pods",
        "table-node-wide",
        "as-table-nodes",
    }
)

# Independent frozen baseline of all 43 Phase-1 built-in step IDs in
# `GROUPS["table-and-negotiation"]` (cross-checked against the checked-in
# `tools/kubectl-skew-harness/golden/kube-apiserver-v1.37.3/control-plane/table-and-negotiation/`
# transcripts so removing any step from the registry fails immediately).
PHASE1_EXPECTED_STEPS: frozenset[str] = frozenset(
    {
        "mk-cm",
        "mk-cm2",
        "mk-secret",
        "mk-svc",
        "mk-svc-headless",
        "mk-deploy",
        "mk-sa",
        "mk-role",
        "mk-rolebinding",
        "table-cm",
        "table-cm-wide",
        "table-cm-show-labels",
        "table-cm-label-columns",
        "table-cm-no-headers",
        "table-secret",
        "table-svc-wide",
        "table-deploy-wide",
        "table-sa",
        "table-role",
        "table-rolebinding-wide",
        "table-namespace",
        "table-multi-kind",
        "table-multi-kind-comma",
        "table-negotiation-accept",
        "as-table-list",
        "as-table-include-none",
        "as-table-include-object",
        "as-table-deployment-wide",
        "as-pom-list",
        "as-pom",
        "protobuf-get",
        "protobuf-list",
        "protobuf-watch-start-rv",
        "protobuf-watch-change",
        "protobuf-watch",
        "protobuf-table-406",
        "protobuf-pom-list",
        "bogus-accept-406",
        "json-wildcard-accept",
        "unsupported-media-type",
        "mk-big",
        "gzip-large-list",
        "gzip-small-not-compressed",
    }
)

GOLDEN_COLUMNS_PATH = Path(__file__).resolve().parent / "golden-table-columns-v1.37.3.json"
GOLDEN_UPSTREAM_ROWS_PATH = Path(__file__).resolve().parent / "golden-k8s-v1.37.3-table-rows.json"
GOLDEN_APISERVER_DIR = SKEW_DIR / "golden" / "kube-apiserver-v1.37.3" / "control-plane" / "table-and-negotiation"
GOLDEN_K3S_DIR = SKEW_DIR / "golden" / "k3s-v1.37.3" / "full-cluster" / "table-and-negotiation"

# Tuple format: (name, type, format, priority)
ColSpec = tuple[str, str, str, int]


def expect(cond: object, msg: object = "assertion failed") -> None:
    """Always-on check that cannot be stripped by `python3 -O` / `PYTHONOPTIMIZE`."""
    if not cond:
        raise AssertionError(str(msg))


def _load_golden_columns() -> tuple[dict[str, list[ColSpec]], dict[str, int]]:
    """Load the frozen upstream Kubernetes v1.37.3 / K3s columnDefinitions and
    row cell counts for all 35 Phase-1 built-in resources."""
    expect(GOLDEN_COLUMNS_PATH.is_file(), f"missing frozen golden columns file: {GOLDEN_COLUMNS_PATH}")
    doc = json.loads(GOLDEN_COLUMNS_PATH.read_text(encoding="utf-8"))
    resources = doc.get("resources")
    expect(isinstance(resources, dict) and len(resources) == 35, f"expected 35 resources in {GOLDEN_COLUMNS_PATH}")
    cols: dict[str, list[ColSpec]] = {}
    cell_counts: dict[str, int] = {}
    for key, entry in resources.items():
        raw_cols = entry.get("columns")
        expect(isinstance(raw_cols, list) and raw_cols, f"{key}: missing columns in {GOLDEN_COLUMNS_PATH}")
        cols[key] = [(str(c[0]), str(c[1]), str(c[2]), int(c[3])) for c in raw_cols]
        cc = entry.get("cellCount")
        expect(isinstance(cc, int) and cc >= len(raw_cols), f"{key}: invalid cellCount {cc!r}")
        cell_counts[key] = cc
    return cols, cell_counts


GOLDEN_COLUMNS, GOLDEN_CELL_COUNTS = _load_golden_columns()


def _verify_checked_in_goldens() -> None:
    """Independently cross-check our frozen column definitions and 43-step
    Phase-1 baseline against the checked-in `kube-apiserver-v1.37.3` and
    `k3s-v1.37.3` golden transcripts."""
    expect(len(PHASE1_EXPECTED_STEPS) == 43, f"expected 43 Phase-1 steps, got {len(PHASE1_EXPECTED_STEPS)}")

    # 1. Verify all 3 checked-in kube-apiserver control-plane transcripts match
    #    the exact 43 Phase-1 + 10 CRD + 6 NODES step-ID partition.
    for slot in ("1.36", "1.37", "1.38"):
        gpath = GOLDEN_APISERVER_DIR / f"kubectl-{slot}.json"
        expect(gpath.is_file(), f"missing checked-in golden transcript: {gpath}")
        gdoc = json.loads(gpath.read_text(encoding="utf-8"))
        passed = frozenset(s["id"] for s in gdoc.get("steps", []) if s.get("status") == "pass")
        skipped = frozenset(s["id"] for s in gdoc.get("steps", []) if s.get("status") == "skip")
        expect(
            skipped == FULL_CLUSTER_NODES_STEPS,
            f"{gpath}: skipped steps {sorted(skipped)} != FULL_CLUSTER_NODES_STEPS",
        )
        expect(
            passed - PHASE2_CRD_STEPS == PHASE1_EXPECTED_STEPS,
            f"{gpath}: passed Phase-1 steps differ from PHASE1_EXPECTED_STEPS: "
            f"missing={sorted(PHASE1_EXPECTED_STEPS - (passed - PHASE2_CRD_STEPS))} "
            f"extra={sorted((passed - PHASE2_CRD_STEPS) - PHASE1_EXPECTED_STEPS)}",
        )

    # 2. Verify checked-in kube-apiserver and K3s v1.37.3 Table columnDefinitions,
    #    row cell counts, and rendered headers agree with GOLDEN_COLUMNS /
    #    GOLDEN_CELL_COUNTS across all checked-in slots.
    transcript_table_steps: dict[str, str] = {
        "as-table-list": "configmaps",
        "as-table-include-none": "configmaps",
        "as-table-include-object": "configmaps",
        "as-table-deployment-wide": "deployments.apps",
        "as-table-pods": "pods",
        "as-table-nodes": "nodes",
    }
    apiserver_steps: dict[str, dict] = {}
    k3s_steps: dict[str, dict] = {}
    for src_name, gdir, required_steps in (
        (
            "kube-apiserver-v1.37.3",
            GOLDEN_APISERVER_DIR,
            ("as-table-list", "as-table-include-none", "as-table-include-object", "as-table-deployment-wide"),
        ),
        (
            "k3s-v1.37.3",
            GOLDEN_K3S_DIR,
            (
                "as-table-list",
                "as-table-include-none",
                "as-table-include-object",
                "as-table-deployment-wide",
                "as-table-pods",
                "as-table-nodes",
            ),
        ),
    ):
        for slot in ("1.36", "1.37", "1.38"):
            tpath = gdir / f"kubectl-{slot}.json"
            expect(tpath.is_file(), f"missing checked-in {src_name} golden transcript: {tpath}")
            steps_map = {s["id"]: s for s in json.loads(tpath.read_text(encoding="utf-8")).get("steps", [])}
            if slot == "1.37":
                if src_name == "kube-apiserver-v1.37.3":
                    apiserver_steps = steps_map
                else:
                    k3s_steps = steps_map

            for step_id in required_steps:
                res_key = transcript_table_steps[step_id]
                st = steps_map.get(step_id)
                expect(
                    st is not None and st.get("status") == "pass",
                    f"{src_name} kubectl-{slot} missing passing {step_id}",
                )
                out = st.get("stdout") or {}
                if "columns" in out:
                    got = [(str(c[0]), str(c[1]), str(c[2]), int(c[3])) for c in out["columns"]]
                else:
                    got = _extract_col_specs(out.get("body") or {})
                expect(
                    got == GOLDEN_COLUMNS[res_key],
                    f"{src_name} kubectl-{slot} {step_id} columns != GOLDEN_COLUMNS[{res_key!r}]: "
                    f"got={got} want={GOLDEN_COLUMNS[res_key]}",
                )

            # Assert len(row["cells"]) == GOLDEN_CELL_COUNTS[res_key] on EVERY
            # Table row present in the transcript.
            checked_rows = 0
            for step_id, st in steps_map.items():
                if st.get("status") != "pass":
                    continue
                out = st.get("stdout")
                if not isinstance(out, dict):
                    continue
                body = out.get("body")
                if not isinstance(body, dict) or body.get("kind") != "Table":
                    continue
                rows = body.get("rows")
                if not isinstance(rows, list):
                    continue
                res_key = transcript_table_steps.get(step_id)
                if res_key is None:
                    # Non-Phase-1 Table steps (e.g. Phase-2 CRD `as-table-crd`):
                    # still assert each row matches its own columnDefinitions length.
                    want_len = len(body.get("columnDefinitions") or [])
                else:
                    want_len = GOLDEN_CELL_COUNTS[res_key]
                expect(len(rows) > 0, f"{src_name} kubectl-{slot} {step_id}: empty Table rows")
                for r_idx, row in enumerate(rows):
                    cells = row.get("cells")
                    expect(
                        isinstance(cells, list) and len(cells) == want_len,
                        f"{src_name} kubectl-{slot} {step_id} row[{r_idx}] cellCount "
                        f"{len(cells) if isinstance(cells, list) else cells!r} != {want_len}",
                    )
                    if res_key is not None:
                        checked_rows += 1
            expect(
                checked_rows >= 2,
                f"{src_name} kubectl-{slot}: expected >= 2 verified built-in Table rows, got {checked_rows}",
            )

    header_checks = [
        (apiserver_steps, "table-cm", "configmaps", False),
        (apiserver_steps, "table-secret", "secrets", False),
        (apiserver_steps, "table-svc-wide", "services", True),
        (apiserver_steps, "table-deploy-wide", "deployments.apps", True),
        (apiserver_steps, "table-sa", "serviceaccounts", False),
        (apiserver_steps, "table-role", "roles.rbac.authorization.k8s.io", False),
        (apiserver_steps, "table-rolebinding-wide", "rolebindings.rbac.authorization.k8s.io", True),
        (apiserver_steps, "table-namespace", "namespaces", False),
        (k3s_steps, "table-pod-wide", "pods", True),
        (k3s_steps, "table-node-wide", "nodes", True),
    ]
    for steps_map, step_id, res_key, wide in header_checks:
        st = steps_map.get(step_id)
        expect(st is not None and st.get("status") == "pass", f"golden missing passing {step_id}")
        first_line = str(st.get("stdout") or "").splitlines()[0]
        _header_matches_cols(first_line, GOLDEN_COLUMNS[res_key], wide=wide)

    # 3. Cross-check ALL 35 Phase-1 kinds (both `columns` and `cellCount`)
    #    against the pinned upstream Kubernetes v1.37.3 TableGenerator row
    #    capture (`golden-k8s-v1.37.3-table-rows.json`), including asymmetric
    #    upstream printers like `ipaddresses.networking.k8s.io` (2 cols / 3 cells).
    expect(
        GOLDEN_UPSTREAM_ROWS_PATH.is_file(),
        f"missing pinned upstream v1.37.3 Table rows capture: {GOLDEN_UPSTREAM_ROWS_PATH}",
    )
    up_doc = json.loads(GOLDEN_UPSTREAM_ROWS_PATH.read_text(encoding="utf-8"))
    expect(up_doc.get("version") == "v1.37.3", f"unexpected upstream capture version: {up_doc.get('version')!r}")
    up_res = up_doc.get("resources")
    expect(
        isinstance(up_res, dict) and set(up_res.keys()) == set(GOLDEN_COLUMNS.keys()),
        f"{GOLDEN_UPSTREAM_ROWS_PATH}: resource keys mismatch GOLDEN_COLUMNS",
    )
    for res_key in sorted(GOLDEN_COLUMNS):
        entry = up_res[res_key]
        up_cols = [(str(c[0]), str(c[1]), str(c[2]), int(c[3])) for c in entry.get("columnDefinitions") or []]
        expect(
            up_cols == GOLDEN_COLUMNS[res_key],
            f"upstream v1.37.3 capture {res_key} columns != GOLDEN_COLUMNS: got={up_cols} want={GOLDEN_COLUMNS[res_key]}",
        )
        rows = entry.get("rows")
        expect(isinstance(rows, list) and len(rows) >= 1, f"upstream v1.37.3 capture {res_key}: missing rows")
        want_cc = GOLDEN_CELL_COUNTS[res_key]
        for r_idx, row in enumerate(rows):
            cells = row.get("cells")
            expect(
                isinstance(cells, list) and len(cells) == want_cc,
                f"upstream v1.37.3 capture {res_key} row[{r_idx}] len(cells)="
                f"{len(cells) if isinstance(cells, list) else cells!r} != GOLDEN_CELL_COUNTS[{res_key!r}]={want_cc}",
            )
        expect(
            entry.get("cellCount") == want_cc,
            f"upstream v1.37.3 capture {res_key} cellCount={entry.get('cellCount')!r} != {want_cc}",
        )


class HarnessServer:
    """Manages a live `rk-apiserver` (`client_go_harness`) subprocess with
    real mTLS authn, RBAC authz, and built-in admission enabled."""

    def __init__(
        self,
        binary: Path,
        workdir: Path,
        guard: SignalGuard,
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT_S,
    ) -> None:
        self.binary = binary
        self.workdir = workdir
        self.guard = guard
        self.startup_timeout = startup_timeout
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.readonly_kubeconfig = workdir / "reader.kubeconfig"
        self.proc: subprocess.Popen[bytes] | None = None
        self.pgid: int | None = None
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
        with self.guard.deferred():
            proc = self.proc
            pgid = self.pgid
            if proc is None:
                return
            try:
                if graceful and self.guard.received is None and self.admin_url and proc.poll() is None:
                    try:
                        self.admin_request("POST", "/shutdown")
                        proc.wait(timeout=10)
                    except Exception:  # noqa: BLE001
                        pass
                elif proc.poll() is None and pgid is not None:
                    try:
                        os.killpg(pgid, signal.SIGTERM)
                    except (ProcessLookupError, PermissionError):
                        pass
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        pass
                if pgid is not None:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                else:
                    kill_process_group(proc, signal.SIGKILL)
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
                self.pgid = None

    def __enter__(self) -> HarnessServer:
        try:
            with self.guard.deferred():
                proc = subprocess.Popen(
                    [
                        str(self.binary),
                        "--kubeconfig",
                        str(self.kubeconfig),
                        "--readonly-kubeconfig",
                        str(self.readonly_kubeconfig),
                        "--enable-rbac",
                        "--enable-admission",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                    start_new_session=True,
                )
                self.proc = proc
                self.pgid = proc.pid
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

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._cleanup(graceful=exc_type is None and self.guard.received is None)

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


def _extract_col_specs(table_doc: dict) -> list[ColSpec]:
    return [
        (
            str(c.get("name", "")),
            str(c.get("type", "")),
            str(c.get("format", "")),
            int(c.get("priority", 0)),
        )
        for c in (table_doc.get("columnDefinitions") or [])
    ]


def _header_matches_cols(header_line: str, cols: list[ColSpec], *, wide: bool) -> None:
    expected = [name.upper() for name, _, _, prio in cols if wide or prio == 0]
    stripped = header_line.strip()
    actual = re.split(r"\s{2,}", stripped) if stripped else []
    expect(
        actual == expected,
        f"rendered header columns mismatch: got={actual!r} expected={expected!r} (raw={header_line!r})",
    )


class Runner:
    """Executes targeted Table parity, PartialObjectMetadata, Protobuf, gzip,
    406/415 negotiation, and kubectl output-format checks for one kubectl slot."""

    def __init__(
        self,
        server: HarnessServer,
        slot: str,
        slot_index: int,
        version: str,
        kubectl: Path,
        workdir: Path,
    ) -> None:
        self.server = server
        self.slot = slot
        self.slot_index = slot_index
        self.version = version
        self.kubectl = kubectl
        self.slug = slot.replace(".", "-")
        self.ns = f"tn-{self.slug}"
        self.workdir = workdir / f"kubectl-{slot}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.shared_cache = self.workdir / "disco-cache"
        self.shared_cache.mkdir(parents=True, exist_ok=True)
        self.client = KubeClient(kubectl, server.kubeconfig, self.workdir, env=self._env())
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []

    def _env(self, extra_env: dict[str, str] | None = None) -> dict[str, str]:
        home = self.workdir / "admin-home"
        home.mkdir(parents=True, exist_ok=True)
        tmp = self.workdir / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": f"{self.kubectl.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "TMPDIR": str(tmp),
            "KUBECONFIG": str(self.server.kubeconfig),
        }
        if extra_env:
            env.update(extra_env)
        return env

    def run_kubectl(
        self,
        *args: str,
        stdin: str | dict | None = None,
        extra_env: dict[str, str] | None = None,
        timeout: float = 30,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            str(self.kubectl),
            f"--kubeconfig={self.server.kubeconfig}",
            f"--cache-dir={self.shared_cache}",
            *args,
        ]
        if stdin is None:
            input_text = None
        elif isinstance(stdin, str):
            input_text = stdin
        else:
            input_text = json.dumps(stdin)
        rc, out, err = run_in_group(cmd, input_text, timeout, self._env(extra_env), self.workdir)
        if rc is None:
            return subprocess.CompletedProcess(cmd, 124, out, err + f"\n<timed out after {timeout}s>")
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def raw_https(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 30.0,
    ) -> tuple[int, dict[str, str], bytes]:
        """Direct raw HTTPS call preserving exact wire bytes (no auto-gunzip)
        so gzip magic, Content-Encoding, Content-Type, and status codes are
        verified verbatim."""
        conn = self.client._conn(timeout)
        hdrs = {"User-Agent": f"rk-table-negotiation/{self.slot}", **self.client.headers, **(headers or {})}
        try:
            conn.request(method, self.client.prefix + path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            rh = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, rh, raw
        finally:
            conn.close()

    def _create_obj(self, doc: dict, *, namespaced: bool = True) -> None:
        args = ["create", "-f", "-"]
        if namespaced:
            args.extend(["-n", self.ns])
        r = self.run_kubectl(*args, stdin=doc)
        expect(
            r.returncode == 0,
            f"create {doc.get('kind')}/{doc.get('metadata', {}).get('name')} failed: {r.stderr}",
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

    # ---- Targeted exit-criteria tests --------------------------------------

    def test_01_table_columns_all_phase1_kinds(self) -> str:
        # Namespace + default SA for admission.
        expect(self.run_kubectl("create", "namespace", self.ns).returncode == 0, f"create ns {self.ns}")
        expect(
            self.run_kubectl("create", "serviceaccount", "default", "-n", self.ns).returncode == 0,
            "create default SA",
        )

        # Unique cluster-scoped names per kubectl slot.
        node_name = f"tn-node-{self.slug}"
        pv_name = f"tn-pv-{self.slug}"
        cr_name = f"tn-cr-{self.slug}"
        crb_name = f"tn-crb-{self.slug}"
        ic_name = f"tn-ic-{self.slug}"
        ip_name = f"10.96.42.{self.slot_index + 10}"
        cidr_name = f"tn-cidr-{self.slug}"
        pc_name = f"tn-pc-{self.slug}"

        # Seed all 35 built-in Phase-1 kinds with rich fields so both standard
        # and `-o wide` cells are exercised.
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": {"name": node_name, "labels": {"node-role.kubernetes.io/worker": ""}},
                "status": {
                    "conditions": [{"type": "Ready", "status": "True"}],
                    "addresses": [{"type": "InternalIP", "address": "10.0.0.10"}],
                    "nodeInfo": {
                        "kubeletVersion": "v1.37.3",
                        "osImage": "Ubuntu 24.04",
                        "kernelVersion": "6.8.0",
                        "containerRuntimeVersion": "containerd://2.0.0",
                    },
                },
            },
            namespaced=False,
        )
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "pod-a", "labels": {"app": "web"}},
                "spec": {
                    "nodeName": node_name,
                    "containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10.1"}],
                },
            }
        )
        r_pst = self.run_kubectl(
            "patch",
            "pod",
            "pod-a",
            "-n",
            self.ns,
            "--subresource=status",
            "--type=merge",
            "-p",
            json.dumps(
                {
                    "status": {
                        "phase": "Running",
                        "podIP": "10.244.0.9",
                        "podIPs": [{"ip": "10.244.0.9"}],
                        "conditions": [{"type": "Ready", "status": "True"}],
                        "containerStatuses": [
                            {
                                "name": "c",
                                "ready": True,
                                "started": True,
                                "restartCount": 0,
                                "image": "registry.k8s.io/pause:3.10.1",
                                "state": {"running": {"startedAt": "2026-01-01T00:00:00Z"}},
                            }
                        ],
                    }
                }
            ),
        )
        expect(r_pst.returncode == 0, f"patch pod-a/status failed: {r_pst.stderr}")

        expect(
            self.run_kubectl("create", "service", "clusterip", "svc-cip", "-n", self.ns, "--tcp=80:8080").returncode == 0,
            "create svc-cip",
        )
        expect(
            self.run_kubectl(
                "create", "service", "clusterip", "svc-headless", "-n", self.ns, "--clusterip=None", "--tcp=80:8080"
            ).returncode
            == 0,
            "create svc-headless",
        )
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "Endpoints",
                "metadata": {"name": "ep-a"},
                "subsets": [{"addresses": [{"ip": "10.244.0.9"}], "ports": [{"port": 8080}]}],
            }
        )
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cm-a", "labels": {"tier": "web", "tn": "yes"}},
                "data": {"a": "1", "b": "2"},
            }
        )
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cm-b", "labels": {"tier": "db", "tn": "yes"}},
                "data": {"a": "9"},
            }
        )
        expect(
            self.run_kubectl("create", "secret", "generic", "sec-a", "-n", self.ns, "--from-literal=k=v").returncode == 0,
            "create sec-a",
        )
        expect(
            self.run_kubectl("create", "serviceaccount", "sa-a", "-n", self.ns).returncode == 0,
            "create sa-a",
        )
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "PersistentVolume",
                "metadata": {"name": pv_name},
                "spec": {
                    "capacity": {"storage": "1Gi"},
                    "accessModes": ["ReadWriteOnce"],
                    "persistentVolumeReclaimPolicy": "Retain",
                    "storageClassName": "standard",
                    "hostPath": {"path": "/tmp/pv"},
                },
            },
            namespaced=False,
        )
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": "pvc-a"},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Gi"}},
                    "storageClassName": "standard",
                },
            }
        )
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "Event",
                "metadata": {"name": "ev-a"},
                "involvedObject": {"kind": "ConfigMap", "name": "cm-a", "namespace": self.ns},
                "reason": "Created",
                "message": "core event message",
                "type": "Normal",
                "count": 1,
                "source": {"component": "test-ctrl"},
            }
        )
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "LimitRange",
                "metadata": {"name": "lr-a"},
                "spec": {"limits": [{"type": "Container", "defaultRequest": {"cpu": "100m"}}]},
            }
        )
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "ResourceQuota",
                "metadata": {"name": "rq-a"},
                "spec": {"hard": {"pods": "10"}},
            }
        )
        r_rqst = self.run_kubectl(
            "patch",
            "resourcequota",
            "rq-a",
            "-n",
            self.ns,
            "--subresource=status",
            "--type=merge",
            "-p",
            '{"status":{"hard":{"pods":"10","limits.cpu":"2"},"used":{"pods":"1","limits.cpu":"500m"}}}',
        )
        expect(r_rqst.returncode == 0, f"patch rq-a/status failed: {r_rqst.stderr}")
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "ReplicationController",
                "metadata": {"name": "rc-a"},
                "spec": {
                    "replicas": 1,
                    "selector": {"app": "rc-a"},
                    "template": {
                        "metadata": {"labels": {"app": "rc-a"}},
                        "spec": {"containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10.1"}]},
                    },
                },
            }
        )
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "PodTemplate",
                "metadata": {"name": "pt-a"},
                "template": {
                    "metadata": {"labels": {"app": "pt-a"}},
                    "spec": {"containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10.1"}]},
                },
            }
        )
        self._create_obj(
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "dep-a"},
                "spec": {
                    "replicas": 2,
                    "selector": {"matchLabels": {"app": "dep-a"}},
                    "template": {
                        "metadata": {"labels": {"app": "dep-a"}},
                        "spec": {"containers": [{"name": "web", "image": "registry.k8s.io/pause:3.10.1"}]},
                    },
                },
            }
        )
        self._create_obj(
            {
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {"name": "rs-a"},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "rs-a"}},
                    "template": {
                        "metadata": {"labels": {"app": "rs-a"}},
                        "spec": {"containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10.1"}]},
                    },
                },
            }
        )
        self._create_obj(
            {
                "apiVersion": "apps/v1",
                "kind": "DaemonSet",
                "metadata": {"name": "ds-a"},
                "spec": {
                    "selector": {"matchLabels": {"app": "ds-a"}},
                    "template": {
                        "metadata": {"labels": {"app": "ds-a"}},
                        "spec": {"containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10.1"}]},
                    },
                },
            }
        )
        self._create_obj(
            {
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "metadata": {"name": "sts-a"},
                "spec": {
                    "serviceName": "svc-headless",
                    "replicas": 3,
                    "selector": {"matchLabels": {"app": "sts-a"}},
                    "template": {
                        "metadata": {"labels": {"app": "sts-a"}},
                        "spec": {"containers": [{"name": "db", "image": "registry.k8s.io/pause:3.10.1"}]},
                    },
                },
            }
        )
        self._create_obj(
            {
                "apiVersion": "apps/v1",
                "kind": "ControllerRevision",
                "metadata": {"name": "crev-a"},
                # Upstream ValidateControllerRevisionCreate: `data` is mandatory (a JSON object).
                "data": {"spec": {}},
                "revision": 7,
            }
        )
        self._create_obj(
            {
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": "lease-a"},
                "spec": {"holderIdentity": "leader-1"},
            }
        )
        self._create_obj(
            {
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {"name": "eps-a"},
                "addressType": "IPv4",
                "endpoints": [{"addresses": ["10.244.0.9"]}],
                "ports": [{"port": 8080, "protocol": "TCP"}],
            }
        )
        self._create_obj(
            {
                "apiVersion": "events.k8s.io/v1",
                "kind": "Event",
                "metadata": {"name": "ev1-a"},
                "eventTime": "2026-01-01T00:00:00.000000Z",
                "reportingController": "test.rustkube.dev/ctrl",
                "reportingInstance": "inst-1",
                "action": "Sync",
                "reason": "Synced",
                "regarding": {"kind": "ConfigMap", "name": "cm-a", "namespace": self.ns},
                "note": "events.k8s.io/v1 note",
                "type": "Normal",
            }
        )
        expect(
            self.run_kubectl("create", "role", "role-a", "-n", self.ns, "--verb=get", "--resource=configmaps").returncode
            == 0,
            "create role-a",
        )
        expect(
            self.run_kubectl(
                "create",
                "rolebinding",
                "rb-a",
                "-n",
                self.ns,
                "--role=role-a",
                "--user=jane",
                f"--serviceaccount={self.ns}:sa-a",
            ).returncode
            == 0,
            "create rb-a",
        )
        expect(
            self.run_kubectl("create", "clusterrole", cr_name, "--verb=get", "--resource=configmaps").returncode == 0,
            f"create clusterrole {cr_name}",
        )
        expect(
            self.run_kubectl(
                "create",
                "clusterrolebinding",
                crb_name,
                f"--clusterrole={cr_name}",
                "--user=alice",
                "--group=ops",
            ).returncode
            == 0,
            f"create clusterrolebinding {crb_name}",
        )
        self._create_obj(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "IngressClass",
                "metadata": {"name": ic_name},
                "spec": {"controller": "example.com/ingress"},
            },
            namespaced=False,
        )
        self._create_obj(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "Ingress",
                "metadata": {"name": "ing-a"},
                "spec": {
                    "ingressClassName": ic_name,
                    "rules": [
                        {
                            "host": "app.example.com",
                            "http": {
                                "paths": [
                                    {
                                        "path": "/",
                                        "pathType": "Prefix",
                                        "backend": {"service": {"name": "svc-cip", "port": {"number": 80}}},
                                    }
                                ]
                            },
                        }
                    ],
                    "tls": [{"hosts": ["app.example.com"], "secretName": "sec-a"}],
                },
            }
        )
        self._create_obj(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": "np-a"},
                "spec": {"podSelector": {"matchLabels": {"app": "web"}}},
            }
        )
        self._create_obj(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "IPAddress",
                "metadata": {"name": ip_name},
                "spec": {
                    "parentRef": {
                        "group": "",
                        "resource": "services",
                        "namespace": self.ns,
                        "name": "svc-cip",
                    }
                },
            },
            namespaced=False,
        )
        self._create_obj(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "ServiceCIDR",
                "metadata": {"name": cidr_name},
                "spec": {"cidrs": ["10.97.0.0/24"]},
            },
            namespaced=False,
        )
        self._create_obj(
            {
                "apiVersion": "policy/v1",
                "kind": "PodDisruptionBudget",
                "metadata": {"name": "pdb-a"},
                "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}},
            }
        )
        self._create_obj(
            {
                "apiVersion": "autoscaling/v1",
                "kind": "HorizontalPodAutoscaler",
                "metadata": {"name": "hpa-a"},
                "spec": {
                    "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "dep-a"},
                    "minReplicas": 1,
                    "maxReplicas": 5,
                    "targetCPUUtilizationPercentage": 80,
                },
            }
        )
        self._create_obj(
            {
                "apiVersion": "autoscaling/v1",
                "kind": "HorizontalPodAutoscaler",
                "metadata": {"name": "hpa-default"},
                "spec": {
                    "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "dep-a"},
                    "minReplicas": 1,
                    "maxReplicas": 5,
                },
            }
        )
        self._create_obj(
            {
                "apiVersion": "scheduling.k8s.io/v1",
                "kind": "PriorityClass",
                "metadata": {"name": pc_name},
                "value": 1000,
                "globalDefault": False,
                "preemptionPolicy": "PreemptLowerPriority",
            },
            namespaced=False,
        )

        # (resource_key, kubectl_resource, obj_name, namespaced, raw_path, expected_cell_substrings)
        checks: list[tuple[str, str, str, bool, str, tuple[str, ...]]] = [
            ("pods", "pods", "pod-a", True, f"/api/v1/namespaces/{self.ns}/pods/pod-a", ("1/1", "Running", "10.244.0.9", node_name)),
            ("services", "services", "svc-headless", True, f"/api/v1/namespaces/{self.ns}/services/svc-headless", ("ClusterIP", "None", "80/TCP")),
            ("endpoints", "endpoints", "ep-a", True, f"/api/v1/namespaces/{self.ns}/endpoints/ep-a", ("10.244.0.9:8080",)),
            ("configmaps", "configmaps", "cm-a", True, f"/api/v1/namespaces/{self.ns}/configmaps/cm-a", ("cm-a", "2")),
            ("secrets", "secrets", "sec-a", True, f"/api/v1/namespaces/{self.ns}/secrets/sec-a", ("Opaque", "1")),
            ("serviceaccounts", "serviceaccounts", "sa-a", True, f"/api/v1/namespaces/{self.ns}/serviceaccounts/sa-a", ("sa-a",)),
            ("namespaces", "namespaces", self.ns, False, f"/api/v1/namespaces/{self.ns}", ("Active",)),
            ("nodes", "nodes", node_name, False, f"/api/v1/nodes/{node_name}", ("Ready", "worker", "v1.37.3", "10.0.0.10")),
            ("persistentvolumes", "persistentvolumes", pv_name, False, f"/api/v1/persistentvolumes/{pv_name}", ("1Gi", "RWO", "Retain", "standard")),
            ("persistentvolumeclaims", "persistentvolumeclaims", "pvc-a", True, f"/api/v1/namespaces/{self.ns}/persistentvolumeclaims/pvc-a", ("Pending", "standard")),
            ("events", "events.v1.", "ev-a", True, f"/api/v1/namespaces/{self.ns}/events/ev-a", ("Normal", "Created", "configmap/cm-a", "core event message")),
            ("limitranges", "limitranges", "lr-a", True, f"/api/v1/namespaces/{self.ns}/limitranges/lr-a", ("lr-a",)),
            ("resourcequotas", "resourcequotas", "rq-a", True, f"/api/v1/namespaces/{self.ns}/resourcequotas/rq-a", ("pods: 1/10", "limits.cpu: 500m/2")),
            ("replicationcontrollers", "replicationcontrollers", "rc-a", True, f"/api/v1/namespaces/{self.ns}/replicationcontrollers/rc-a", ("rc-a", "app=rc-a")),
            ("podtemplates", "podtemplates", "pt-a", True, f"/api/v1/namespaces/{self.ns}/podtemplates/pt-a", ("pt-a", "app=pt-a")),
            ("deployments.apps", "deployments.apps", "dep-a", True, f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-a", ("0/2", "web", "app=dep-a")),
            ("replicasets.apps", "replicasets.apps", "rs-a", True, f"/apis/apps/v1/namespaces/{self.ns}/replicasets/rs-a", ("rs-a", "app=rs-a")),
            ("daemonsets.apps", "daemonsets.apps", "ds-a", True, f"/apis/apps/v1/namespaces/{self.ns}/daemonsets/ds-a", ("ds-a", "app=ds-a")),
            ("statefulsets.apps", "statefulsets.apps", "sts-a", True, f"/apis/apps/v1/namespaces/{self.ns}/statefulsets/sts-a", ("0/3", "db")),
            ("controllerrevisions.apps", "controllerrevisions.apps", "crev-a", True, f"/apis/apps/v1/namespaces/{self.ns}/controllerrevisions/crev-a", ("crev-a", "<none>", "7")),
            ("leases.coordination.k8s.io", "leases.coordination.k8s.io", "lease-a", True, f"/apis/coordination.k8s.io/v1/namespaces/{self.ns}/leases/lease-a", ("lease-a", "leader-1")),
            ("endpointslices.discovery.k8s.io", "endpointslices.discovery.k8s.io", "eps-a", True, f"/apis/discovery.k8s.io/v1/namespaces/{self.ns}/endpointslices/eps-a", ("IPv4", "8080", "10.244.0.9")),
            ("events.events.k8s.io", "events.v1.events.k8s.io", "ev1-a", True, f"/apis/events.k8s.io/v1/namespaces/{self.ns}/events/ev1-a", ("Normal", "Synced", "configmap/cm-a", "events.k8s.io/v1 note")),
            ("roles.rbac.authorization.k8s.io", "roles.rbac.authorization.k8s.io", "role-a", True, f"/apis/rbac.authorization.k8s.io/v1/namespaces/{self.ns}/roles/role-a", ("role-a",)),
            ("rolebindings.rbac.authorization.k8s.io", "rolebindings.rbac.authorization.k8s.io", "rb-a", True, f"/apis/rbac.authorization.k8s.io/v1/namespaces/{self.ns}/rolebindings/rb-a", ("Role/role-a", "jane", f"{self.ns}/sa-a")),
            ("clusterroles.rbac.authorization.k8s.io", "clusterroles.rbac.authorization.k8s.io", cr_name, False, f"/apis/rbac.authorization.k8s.io/v1/clusterroles/{cr_name}", (cr_name,)),
            ("clusterrolebindings.rbac.authorization.k8s.io", "clusterrolebindings.rbac.authorization.k8s.io", crb_name, False, f"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{crb_name}", (f"ClusterRole/{cr_name}", "alice", "ops")),
            ("ingresses.networking.k8s.io", "ingresses.networking.k8s.io", "ing-a", True, f"/apis/networking.k8s.io/v1/namespaces/{self.ns}/ingresses/ing-a", (ic_name, "app.example.com", "80, 443")),
            ("networkpolicies.networking.k8s.io", "networkpolicies.networking.k8s.io", "np-a", True, f"/apis/networking.k8s.io/v1/namespaces/{self.ns}/networkpolicies/np-a", ("app=web",)),
            ("ingressclasses.networking.k8s.io", "ingressclasses.networking.k8s.io", ic_name, False, f"/apis/networking.k8s.io/v1/ingressclasses/{ic_name}", ("example.com/ingress",)),
            ("ipaddresses.networking.k8s.io", "ipaddresses.networking.k8s.io", ip_name, False, f"/apis/networking.k8s.io/v1/ipaddresses/{ip_name}", (f"services/{self.ns}/svc-cip",)),
            ("servicecidrs.networking.k8s.io", "servicecidrs.networking.k8s.io", cidr_name, False, f"/apis/networking.k8s.io/v1/servicecidrs/{cidr_name}", ("10.97.0.0/24",)),
            ("poddisruptionbudgets.policy", "poddisruptionbudgets.policy", "pdb-a", True, f"/apis/policy/v1/namespaces/{self.ns}/poddisruptionbudgets/pdb-a", ("1", "N/A")),
            ("horizontalpodautoscalers.autoscaling", "horizontalpodautoscalers.autoscaling", "hpa-a", True, f"/apis/autoscaling/v1/namespaces/{self.ns}/horizontalpodautoscalers/hpa-a", ("Deployment/dep-a", "cpu: <unknown>/80%")),
            ("priorityclasses.scheduling.k8s.io", "priorityclasses.scheduling.k8s.io", pc_name, False, f"/apis/scheduling.k8s.io/v1/priorityclasses/{pc_name}", ("1000", "false", "PreemptLowerPriority")),
        ]
        expect(len(checks) == len(GOLDEN_COLUMNS) == 35, f"expected 35 Phase-1 kinds, got {len(checks)}")

        for key, k_res, obj_name, is_ns, raw_path, cell_needles in checks:
            want_cols = GOLDEN_COLUMNS[key]
            want_cell_count = GOLDEN_CELL_COUNTS[key]
            # 1. Raw HTTP `as=Table` column definitions & row cell count parity
            #    against the frozen upstream v1.37.3 / K3s golden.
            status, hdrs, raw = self.raw_https("GET", raw_path, headers={"Accept": ACCEPT_TABLE_V1})
            expect(status == 200, f"{key}: as=Table GET {raw_path} returned {status}: {raw[:200]!r}")
            expect(hdrs.get("content-type") == CT_JSON, f"{key}: unexpected Content-Type {hdrs}")
            doc = json.loads(raw.decode("utf-8"))
            expect(doc.get("kind") == "Table" and doc.get("apiVersion") == "meta.k8s.io/v1", f"{key}: bad Table header: {doc}")
            got_cols = _extract_col_specs(doc)
            expect(got_cols == want_cols, f"{key}: columnDefinitions mismatch:\n  got:  {got_cols}\n  want: {want_cols}")
            rows = doc.get("rows") or []
            expect(len(rows) == 1, f"{key}: expected 1 row, got {len(rows)}")
            cells = rows[0].get("cells") or []
            expect(
                len(cells) == want_cell_count,
                f"{key}: cells length {len(cells)} != expected golden cellCount {want_cell_count}",
            )
            if key == "ipaddresses.networking.k8s.io":
                # Upstream v1.37.3 printers.go:746,3231 advertises 2 columns (Name, ParentRef)
                # and emits 3 cells (name, parentRef, age).
                expect(
                    cells[0] == ip_name
                    and cells[1] == f"services/{self.ns}/svc-cip"
                    and isinstance(cells[2], str)
                    and bool(cells[2]),
                    f"ipaddresses cells mismatch upstream v1.37.3 (name, parentRef, age): {cells!r}",
                )

            # 2. Live `kubectl get` (standard) & `kubectl get -o wide`.
            base_cmd = ["get", k_res, obj_name]
            if is_ns:
                base_cmd.extend(["-n", self.ns])
            r_std = self.run_kubectl(*base_cmd)
            expect(r_std.returncode == 0, f"{key}: kubectl get failed: {r_std.stderr}")
            std_lines = [ln for ln in r_std.stdout.splitlines() if ln.strip()]
            expect(len(std_lines) >= 2, f"{key}: expected header + row, got: {r_std.stdout!r}")
            _header_matches_cols(std_lines[0], want_cols, wide=False)

            r_wide = self.run_kubectl(*base_cmd, "-o", "wide")
            expect(r_wide.returncode == 0, f"{key}: kubectl get -o wide failed: {r_wide.stderr}")
            wide_lines = [ln for ln in r_wide.stdout.splitlines() if ln.strip()]
            expect(len(wide_lines) >= 2, f"{key}: expected wide header + row, got: {r_wide.stdout!r}")
            _header_matches_cols(wide_lines[0], want_cols, wide=True)
            for needle in cell_needles:
                expect(
                    needle in r_wide.stdout,
                    f"{key}: expected {needle!r} in `kubectl get -o wide` output:\n{r_wide.stdout}",
                )

        # Verify no-target autoscaling/v1 HPA defaults to 80% CPU utilization
        # (upstream conversion.go:428-443 -> "cpu: <unknown>/80%").
        hpa_def_path = f"/apis/autoscaling/v1/namespaces/{self.ns}/horizontalpodautoscalers/hpa-default"
        st_hd, _, raw_hd = self.raw_https("GET", hpa_def_path, headers={"Accept": ACCEPT_TABLE_V1})
        expect(st_hd == 200, f"hpa-default as=Table returned {st_hd}: {raw_hd[:200]!r}")
        hd_cells = json.loads(raw_hd)["rows"][0]["cells"]
        expect(hd_cells[2] == "cpu: <unknown>/80%", f"hpa-default expected default 80% CPU target, got cells={hd_cells!r}")
        r_hd = self.run_kubectl("get", "horizontalpodautoscalers.autoscaling", "hpa-default", "-n", self.ns)
        expect(
            r_hd.returncode == 0 and "cpu: <unknown>/80%" in r_hd.stdout,
            f"hpa-default kubectl get mismatch:\n{r_hd.stdout}\n{r_hd.stderr}",
        )

        return "35/35 built-in Phase-1 kinds matched frozen K3s/v1.37.3 goldens + IPAddress 3-cell & HPA 80% default"

    def test_02_table_include_object_v1beta1_and_wire_accept(self) -> str:
        cm_path = f"/api/v1/namespaces/{self.ns}/configmaps/cm-a"

        # 1. Default (`includeObject` omitted -> Metadata) & explicit `includeObject=Metadata`.
        for suffix in ("", "?includeObject=Metadata"):
            st, hdrs, raw = self.raw_https("GET", cm_path + suffix, headers={"Accept": ACCEPT_TABLE_V1})
            expect(st == 200 and hdrs.get("content-type") == CT_JSON, f"Table {suffix}: {st} {hdrs}")
            doc = json.loads(raw)
            obj = doc["rows"][0].get("object")
            expect(
                isinstance(obj, dict)
                and obj.get("kind") == "PartialObjectMetadata"
                and obj.get("apiVersion") == "meta.k8s.io/v1"
                and set(obj.keys()) == {"kind", "apiVersion", "metadata"},
                f"includeObject=Metadata leaked fields or wrong type: {obj}",
            )
            expect("data" not in obj and obj["metadata"]["name"] == "cm-a", obj)

        # 2. `includeObject=None`: row carries no object (null / omitted).
        st_none, _, raw_none = self.raw_https("GET", cm_path + "?includeObject=None", headers={"Accept": ACCEPT_TABLE_V1})
        expect(st_none == 200, f"includeObject=None returned {st_none}")
        doc_none = json.loads(raw_none)
        expect(not doc_none["rows"][0].get("object"), f"includeObject=None carried object: {doc_none['rows'][0]}")
        expect(doc_none["rows"][0]["cells"][1] == 2, doc_none["rows"][0])

        # 3. `includeObject=Object`: full typed ConfigMap with data.
        st_obj, _, raw_obj = self.raw_https("GET", cm_path + "?includeObject=Object", headers={"Accept": ACCEPT_TABLE_V1})
        expect(st_obj == 200, f"includeObject=Object returned {st_obj}")
        row_obj = json.loads(raw_obj)["rows"][0]["object"]
        expect(
            row_obj.get("kind") == "ConfigMap"
            and row_obj.get("apiVersion") == "v1"
            and row_obj.get("data") == {"a": "1", "b": "2"},
            f"includeObject=Object mismatch: {row_obj}",
        )

        # 4. `includeObject=Bogus`: HTTP 400 BadRequest on GET AND on collection DELETE (without mutating storage!).
        st_bad, _, raw_bad = self.raw_https("GET", cm_path + "?includeObject=Bogus", headers={"Accept": ACCEPT_TABLE_V1})
        expect(st_bad == 400, f"includeObject=Bogus expected 400, got {st_bad}: {raw_bad!r}")
        bad_doc = json.loads(raw_bad)
        expect(bad_doc.get("kind") == "Status" and bad_doc.get("code") == 400, bad_doc)

        cm_coll_sel = f"/api/v1/namespaces/{self.ns}/configmaps?labelSelector=tn%3Dyes"
        st_del_bad, _, raw_del_bad = self.raw_https(
            "DELETE",
            cm_coll_sel + "&includeObject=Bogus",
            headers={"Accept": ACCEPT_TABLE_V1},
        )
        expect(st_del_bad == 400, f"DELETE collection includeObject=Bogus expected 400, got {st_del_bad}: {raw_del_bad!r}")
        st_chk, _, raw_chk = self.raw_https("GET", cm_coll_sel, headers={"Accept": CT_JSON})
        expect(st_chk == 200, f"GET after rejected DELETE collection failed: {st_chk}")
        surviving = sorted(i["metadata"]["name"] for i in json.loads(raw_chk).get("items", []))
        expect(surviving == ["cm-a", "cm-b"], f"DELETE collection mutated storage on 400: surviving={surviving}")

        # 5. `meta.k8s.io/v1beta1` Table negotiation.
        st_b1, hdrs_b1, raw_b1 = self.raw_https("GET", cm_path, headers={"Accept": ACCEPT_TABLE_V1BETA1})
        expect(st_b1 == 200 and hdrs_b1.get("content-type") == CT_JSON, f"v1beta1 Table failed: {st_b1}")
        doc_b1 = json.loads(raw_b1)
        expect(
            doc_b1.get("kind") == "Table"
            and doc_b1.get("apiVersion") == "meta.k8s.io/v1beta1"
            and doc_b1["rows"][0]["object"]["apiVersion"] == "meta.k8s.io/v1beta1",
            doc_b1,
        )

        # 6. Verify live `kubectl get` sends `as=Table` on the wire via `/requests`.
        self.server.clear_requests()
        rk = self.run_kubectl("get", "configmap", "cm-a", "-n", self.ns)
        expect(rk.returncode == 0, rk.stderr)
        reqs = self.server.get_requests()
        expect(
            any(
                q.get("method") == "GET"
                and urlsplit(str(q.get("target") or "")).path == cm_path
                and "as=Table" in str(q.get("accept") or "")
                and q.get("status") == 200
                for q in reqs
            ),
            f"expected kubectl get to send as=Table Accept header, got: {reqs}",
        )
        return "includeObject=Metadata/None/Object/Bogus(400) + v1beta1 + wire as=Table verified"

    def test_03_partial_object_metadata_single_and_list(self) -> str:
        targets = [
            ("ConfigMap", f"/api/v1/namespaces/{self.ns}/configmaps/cm-a", f"/api/v1/namespaces/{self.ns}/configmaps?labelSelector=tn%3Dyes", "cm-a"),
            ("Secret", f"/api/v1/namespaces/{self.ns}/secrets/sec-a", f"/api/v1/namespaces/{self.ns}/secrets", "sec-a"),
            ("Pod", f"/api/v1/namespaces/{self.ns}/pods/pod-a", f"/api/v1/namespaces/{self.ns}/pods", "pod-a"),
            ("Deployment", f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-a", f"/apis/apps/v1/namespaces/{self.ns}/deployments", "dep-a"),
            ("Service", f"/api/v1/namespaces/{self.ns}/services/svc-cip", f"/api/v1/namespaces/{self.ns}/services", "svc-cip"),
        ]
        forbidden_keys = {"spec", "data", "binaryData", "stringData", "status", "rules", "subjects", "type"}

        for kind, single_path, list_path, expected_name in targets:
            # 1. Single GET JSON `PartialObjectMetadata`.
            st, hdrs, raw = self.raw_https("GET", single_path, headers={"Accept": ACCEPT_POM_JSON})
            expect(st == 200 and hdrs.get("content-type") == CT_JSON, f"POM {kind}: {st} {hdrs}")
            doc = json.loads(raw)
            expect(
                doc.get("apiVersion") == "meta.k8s.io/v1"
                and doc.get("kind") == "PartialObjectMetadata"
                and set(doc.keys()) == {"apiVersion", "kind", "metadata"},
                f"POM {kind} unexpected keys/header: {doc}",
            )
            expect(not (set(doc.keys()) & forbidden_keys), f"POM {kind} leaked body fields: {doc}")
            meta = doc["metadata"]
            expect(
                meta.get("name") == expected_name
                and bool(meta.get("uid"))
                and bool(meta.get("resourceVersion")),
                f"POM {kind} missing metadata fields: {meta}",
            )

            # 2. Collection LIST JSON `PartialObjectMetadataList`.
            stl, hdrsl, rawl = self.raw_https("GET", list_path, headers={"Accept": ACCEPT_POML_JSON})
            expect(stl == 200 and hdrsl.get("content-type") == CT_JSON, f"POML {kind}: {stl} {hdrsl}")
            ldoc = json.loads(rawl)
            expect(
                ldoc.get("apiVersion") == "meta.k8s.io/v1"
                and ldoc.get("kind") == "PartialObjectMetadataList"
                and set(ldoc.keys()) == {"apiVersion", "kind", "metadata", "items"},
                f"POML {kind} unexpected keys/header: {ldoc}",
            )
            items = ldoc.get("items") or []
            expect(len(items) >= 1, f"POML {kind} expected >= 1 item")
            for item in items:
                expect(
                    item.get("apiVersion") == "meta.k8s.io/v1"
                    and item.get("kind") == "PartialObjectMetadata"
                    and set(item.keys()) == {"apiVersion", "kind", "metadata"},
                    f"POML {kind} item leaked fields: {item}",
                )
            expect(any(i["metadata"]["name"] == expected_name for i in items), f"POML {kind} missing {expected_name}")

        # 3. Protobuf `PartialObjectMetadata` (GET) & `PartialObjectMetadataList` (LIST)
        #    across all 5 kinds (ConfigMap, Secret, Pod, Deployment, Service), verifying
        #    empty `_unknownFields` on BOTH the enclosing list root AND every item.
        for kind, single_path, list_path, expected_name in targets:
            st_pb, hdrs_pb, raw_pb = self.raw_https("GET", single_path, headers={"Accept": ACCEPT_POM_PB})
            expect(st_pb == 200 and hdrs_pb.get("content-type") == CT_PB, f"PB POM {kind}: {st_pb} {hdrs_pb}")
            expect(raw_pb.startswith(b"k8s\x00"), f"PB POM {kind} missing k8s\\0 magic: {raw_pb[:8]!r}")
            dec_pb = skew_proto.decode_unknown(raw_pb)
            pb_obj = dec_pb["object"]
            expect(
                dec_pb["apiVersion"] == "meta.k8s.io/v1"
                and dec_pb["kind"] == "PartialObjectMetadata"
                and pb_obj["metadata"]["name"] == expected_name
                and "_unknownFields" not in pb_obj
                and set(pb_obj.keys()) <= {"apiVersion", "kind", "metadata"}
                and not (set(pb_obj.keys()) & forbidden_keys),
                f"PB POM {kind} decode mismatch: {dec_pb}",
            )

            st_pbl, hdrs_pbl, raw_pbl = self.raw_https("GET", list_path, headers={"Accept": ACCEPT_POML_PB})
            expect(st_pbl == 200 and hdrs_pbl.get("content-type") == CT_PB, f"PB POML {kind}: {st_pbl} {hdrs_pbl}")
            expect(raw_pbl.startswith(b"k8s\x00"), f"PB POML {kind} missing k8s\\0 magic: {raw_pbl[:8]!r}")
            dec_pbl = skew_proto.decode_unknown(raw_pbl)
            pbl_root = dec_pbl["object"]
            pbl_items = pbl_root.get("items") or []
            pbl_names = sorted(i["metadata"]["name"] for i in pbl_items)
            expect(
                dec_pbl["apiVersion"] == "meta.k8s.io/v1"
                and dec_pbl["kind"] == "PartialObjectMetadataList"
                and "_unknownFields" not in pbl_root
                and set(pbl_root.keys()) <= {"apiVersion", "kind", "metadata", "items"}
                and len(pbl_items) >= 1
                and expected_name in pbl_names
                and all(
                    "_unknownFields" not in i
                    and set(i.keys()) <= {"apiVersion", "kind", "metadata"}
                    and not (set(i.keys()) & forbidden_keys)
                    for i in pbl_items
                ),
                f"PB POML {kind} decode mismatch: {dec_pbl}",
            )
            if kind == "ConfigMap":
                expect(pbl_names == ["cm-a", "cm-b"], f"PB POML ConfigMap names mismatch: {pbl_names}")

        cm_single = f"/api/v1/namespaces/{self.ns}/configmaps/cm-a"
        cm_list = f"/api/v1/namespaces/{self.ns}/configmaps?labelSelector=tn%3Dyes"

        # 4. Verb mismatch returns 406 NotAcceptable.
        st_m1, _, raw_m1 = self.raw_https("GET", cm_list, headers={"Accept": ACCEPT_POM_JSON})
        expect(st_m1 == 406 and json.loads(raw_m1).get("reason") == "NotAcceptable", f"POM on LIST: {st_m1} {raw_m1!r}")
        st_m2, _, raw_m2 = self.raw_https("GET", cm_single, headers={"Accept": ACCEPT_POML_JSON})
        expect(st_m2 == 406 and json.loads(raw_m2).get("reason") == "NotAcceptable", f"POML on GET: {st_m2} {raw_m2!r}")

        return "JSON + Protobuf PartialObjectMetadata(List) across 5 kinds with 0 body leaks + 406 verb guards"

    def test_04_protobuf_qweights_gzip_and_406_415(self) -> str:
        cm_single = f"/api/v1/namespaces/{self.ns}/configmaps/cm-a"
        cm_list = f"/api/v1/namespaces/{self.ns}/configmaps?labelSelector=tn%3Dyes"

        # 1. Protobuf GET + LIST (magic prefix + decoded envelope & payload).
        st, hdrs, raw = self.raw_https("GET", cm_single, headers={"Accept": CT_PB})
        expect(st == 200 and hdrs.get("content-type") == CT_PB, f"PB GET: {st} {hdrs}")
        expect(raw[:4] == b"k8s\x00", f"PB GET missing k8s\\0 magic: {raw[:8]!r}")
        dec = skew_proto.decode_unknown(raw)
        expect(
            dec["apiVersion"] == "v1"
            and dec["kind"] == "ConfigMap"
            and dec["contentType"] == ""
            and "_unknownFields" not in dec["object"]
            and dec["object"]["metadata"]["name"] == "cm-a"
            and dec["object"]["data"] == {"a": "1", "b": "2"},
            f"PB GET decode mismatch: {dec}",
        )

        stl, hdrsl, rawl = self.raw_https("GET", cm_list, headers={"Accept": CT_PB})
        expect(stl == 200 and hdrsl.get("content-type") == CT_PB, f"PB LIST: {stl} {hdrsl}")
        expect(rawl[:4] == b"k8s\x00", f"PB LIST missing k8s\\0 magic")
        decl = skew_proto.decode_unknown(rawl)
        expect(
            decl["apiVersion"] == "v1"
            and decl["kind"] == "ConfigMapList"
            and sorted(i["metadata"]["name"] for i in decl["object"]["items"]) == ["cm-a", "cm-b"],
            f"PB LIST decode mismatch: {decl}",
        )

        # 2. Quality-weight (`q=`) negotiation & wildcard.
        # Server preference order matches upstream Kubernetes: JSON, YAML, Protobuf.
        q_cases = [
            (f"{CT_PB};q=0.5, {CT_JSON};q=0.9", CT_JSON),
            (f"{CT_JSON};q=0.5, {CT_PB};q=0.9", CT_PB),
            (f"{CT_JSON};q=0, */*", CT_YAML),
            (f"{CT_JSON};q=0, {CT_YAML};q=0, */*", CT_PB),
            ("*/*", CT_JSON),
        ]
        for accept_hdr, want_ct in q_cases:
            sq, hq, bq = self.raw_https("GET", cm_single, headers={"Accept": accept_hdr})
            expect(
                sq == 200 and hq.get("content-type") == want_ct,
                f"Accept: {accept_hdr!r} expected 200 {want_ct!r}, got {sq} {hq.get('content-type')!r}",
            )
            if want_ct == CT_PB:
                expect(bq.startswith(b"k8s\x00"), f"Accept: {accept_hdr!r} missing k8s\\0 magic")
            elif want_ct == CT_YAML:
                text = bq.decode("utf-8")
                expect("kind: ConfigMap" in text, f"Accept: {accept_hdr!r} bad YAML: {text[:200]!r}")
            else:
                expect(json.loads(bq).get("kind") == "ConfigMap", f"Accept: {accept_hdr!r} bad JSON")

        # 3. Gzip content negotiation (>= 128 KiB compressed, < 128 KiB uncompressed).
        big_payload = "z" * 220_000
        self._create_obj(
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cm-big", "labels": {"size": "big"}},
                "data": {"blob": big_payload},
            }
        )
        big_single = f"/api/v1/namespaces/{self.ns}/configmaps/cm-big"
        big_list = f"/api/v1/namespaces/{self.ns}/configmaps?labelSelector=size%3Dbig"

        # Uncompressed reference.
        su, hu, bu = self.raw_https("GET", big_list, headers={"Accept": CT_JSON})
        expect(su == 200 and "content-encoding" not in hu, f"uncompressed big_list: {su} {hu}")
        expect(len(bu) >= 128 * 1024, f"expected big_list >= 128 KiB, got {len(bu)}")

        # Gzipped JSON LIST + GET.
        for path in (big_single, big_list):
            sg, hg, bg = self.raw_https("GET", path, headers={"Accept": CT_JSON, "Accept-Encoding": "gzip"})
            expect(
                sg == 200
                and hg.get("content-encoding") == "gzip"
                and "accept-encoding" in hg.get("vary", "").lower(),
                f"gzip GET {path} expected Content-Encoding: gzip + Vary: Accept-Encoding, got {sg} {hg}",
            )
            expect(bg[:2] == b"\x1f\x8b", f"gzip GET {path} missing gzip magic 1f8b: {bg[:4]!r}")
            plain = gzip.decompress(bg)
            if path == big_list:
                expect(plain == bu, "decompressed gzip big_list != uncompressed bytes")
            doc_g = json.loads(plain)
            if path == big_single:
                expect(doc_g["data"]["blob"] == big_payload, "decompressed single big CM mismatch")
            else:
                expect(doc_g["items"][0]["metadata"]["name"] == "cm-big", "decompressed list big CM mismatch")

        # Gzipped Protobuf GET.
        sgp, hgp, bgp = self.raw_https("GET", big_single, headers={"Accept": CT_PB, "Accept-Encoding": "gzip"})
        expect(
            sgp == 200 and hgp.get("content-encoding") == "gzip" and hgp.get("content-type") == CT_PB,
            f"gzip PB GET failed: {sgp} {hgp}",
        )
        expect(bgp[:2] == b"\x1f\x8b", "gzip PB missing 1f8b magic")
        plain_pb = gzip.decompress(bgp)
        expect(plain_pb.startswith(b"k8s\x00"), "decompressed gzip PB missing k8s\\0 magic")
        expect(skew_proto.decode_unknown(plain_pb)["object"]["metadata"]["name"] == "cm-big", "gzip PB name mismatch")

        # `Accept-Encoding: gzip;q=0` must NOT compress even when >= 128 KiB,
        # and still advertises `Vary: Accept-Encoding` for the large identity variant.
        sq0, hq0, bq0 = self.raw_https("GET", big_single, headers={"Accept": CT_JSON, "Accept-Encoding": "gzip;q=0"})
        expect(
            sq0 == 200
            and "content-encoding" not in hq0
            and "accept-encoding" in hq0.get("vary", "").lower(),
            f"gzip;q=0 unexpected headers: {hq0}",
        )
        expect(json.loads(bq0)["metadata"]["name"] == "cm-big", "gzip;q=0 bad JSON")

        # Small response (< 128 KiB) with `Accept-Encoding: gzip` must NOT compress.
        ss, hs, bs = self.raw_https("GET", cm_single, headers={"Accept": CT_JSON, "Accept-Encoding": "gzip"})
        expect(ss == 200 and "content-encoding" not in hs, f"small response unexpectedly gzipped: {hs}")
        expect(json.loads(bs)["metadata"]["name"] == "cm-a", "small response bad JSON")

        # Small response with `Accept-Encoding: gzip, identity;q=0` MUST compress with gzip.
        sfg, hfg, bfg = self.raw_https(
            "GET", cm_single, headers={"Accept": CT_JSON, "Accept-Encoding": "gzip, identity;q=0"}
        )
        expect(
            sfg == 200
            and hfg.get("content-encoding") == "gzip"
            and "accept-encoding" in hfg.get("vary", "").lower()
            and bfg[:2] == b"\x1f\x8b",
            f"gzip, identity;q=0 failed: {sfg} {hfg}",
        )
        expect(json.loads(gzip.decompress(bfg))["metadata"]["name"] == "cm-a", "gzip, identity;q=0 body mismatch")

        # `Accept-Encoding: *;q=0` and `identity;q=0` return 406 NotAcceptable + `Vary: Accept-Encoding`.
        for bad_ae in ("*;q=0", "identity;q=0"):
            sae, hae, bae = self.raw_https("GET", cm_single, headers={"Accept": CT_JSON, "Accept-Encoding": bad_ae})
            expect(
                sae == 406
                and "accept-encoding" in hae.get("vary", "").lower()
                and json.loads(bae).get("reason") == "NotAcceptable",
                f"Accept-Encoding: {bad_ae!r} expected 406 + Vary, got {sae} {hae} {bae[:200]!r}",
            )

        # 4. `406 Not Acceptable` matrix.
        bad_accepts = [
            "application/xml",
            "text/html",
            "application/x-bogus",
            "application/json;as=Bogus;v=v1;g=meta.k8s.io",
            "application/json;as=Table;v=v99;g=meta.k8s.io",
            "application/json;as=Table;v=v1;g=bogus.k8s.io",
            "application/vnd.kubernetes.protobuf;as=Table;v=v1;g=meta.k8s.io",
            "application/json;q=0, application/vnd.kubernetes.protobuf;q=0",
        ]
        for bad_acc in bad_accepts:
            s406, _, b406 = self.raw_https("GET", cm_single, headers={"Accept": bad_acc})
            expect(s406 == 406, f"Accept: {bad_acc!r} expected 406, got {s406}: {b406[:200]!r}")
            st_doc = json.loads(b406)
            expect(
                st_doc.get("kind") == "Status"
                and st_doc.get("code") == 406
                and st_doc.get("reason") == "NotAcceptable",
                f"Accept: {bad_acc!r} unexpected 406 Status: {st_doc}",
            )

        # 5. `415 Unsupported Media Type` matrix.
        cm_coll = f"/api/v1/namespaces/{self.ns}/configmaps"
        for bad_ct in ("application/xml", "application/x-bogus"):
            s415, _, b415 = self.raw_https("POST", cm_coll, headers={"Content-Type": bad_ct}, body=b"{}")
            expect(s415 == 415, f"POST Content-Type: {bad_ct!r} expected 415, got {s415}: {b415[:200]!r}")
            st415 = json.loads(b415)
            expect(
                st415.get("kind") == "Status"
                and st415.get("code") == 415
                and st415.get("reason") == "UnsupportedMediaType",
                f"POST Content-Type: {bad_ct!r} unexpected 415 Status: {st415}",
            )

        return "Protobuf GET/LIST + q-weights + gzip (JSON+PB >=128KiB / small / q=0) + 8x 406 + 2x 415 OK"

    def test_05_kubectl_output_formats_and_raw(self) -> str:
        # 1. `-o json`
        rj = self.run_kubectl("get", "configmap", "cm-a", "-n", self.ns, "-o", "json")
        expect(rj.returncode == 0, f"-o json failed: {rj.stderr}")
        jdoc = json.loads(rj.stdout)
        expect(jdoc.get("kind") == "ConfigMap" and jdoc.get("data") == {"a": "1", "b": "2"}, jdoc)

        # 2. `-o yaml`
        ry = self.run_kubectl("get", "configmap", "cm-a", "-n", self.ns, "-o", "yaml")
        expect(ry.returncode == 0, f"-o yaml failed: {ry.stderr}")
        expect(
            "apiVersion: v1" in ry.stdout and "kind: ConfigMap" in ry.stdout and "name: cm-a" in ry.stdout,
            f"unexpected -o yaml output:\n{ry.stdout}",
        )

        # 3. `-o name`
        rn = self.run_kubectl("get", "configmaps", "-n", self.ns, "-l", "tn=yes", "-o", "name")
        expect(rn.returncode == 0, f"-o name failed: {rn.stderr}")
        expect(sorted(rn.stdout.strip().splitlines()) == ["configmap/cm-a", "configmap/cm-b"], rn.stdout)

        # 4. `-o wide`
        rw = self.run_kubectl("get", "deployment", "dep-a", "-n", self.ns, "-o", "wide")
        expect(rw.returncode == 0, f"-o wide failed: {rw.stderr}")
        expect(
            all(tok in rw.stdout for tok in ("CONTAINERS", "IMAGES", "SELECTOR", "web", "app=dep-a")),
            f"unexpected -o wide output:\n{rw.stdout}",
        )

        # 5. `-o custom-columns=...`
        rc = self.run_kubectl(
            "get",
            "configmaps",
            "-n",
            self.ns,
            "-l",
            "tn=yes",
            "--sort-by=.metadata.name",
            "-o",
            "custom-columns=NAME:.metadata.name,VAL_A:.data.a",
        )
        expect(rc.returncode == 0, f"-o custom-columns failed: {rc.stderr}")
        clines = [ln.split() for ln in rc.stdout.strip().splitlines()]
        expect(clines == [["NAME", "VAL_A"], ["cm-a", "1"], ["cm-b", "9"]], f"unexpected custom-columns: {clines}")

        # 6. `--no-headers` + `--sort-by=.metadata.name`
        rnh = self.run_kubectl(
            "get", "configmaps", "-n", self.ns, "-l", "tn=yes", "--no-headers", "--sort-by=.metadata.name"
        )
        expect(rnh.returncode == 0, f"--no-headers failed: {rnh.stderr}")
        nh_lines = [ln.split() for ln in rnh.stdout.strip().splitlines()]
        expect(
            len(nh_lines) == 2
            and nh_lines[0][0] == "cm-a"
            and nh_lines[0][1] == "2"
            and nh_lines[1][0] == "cm-b"
            and nh_lines[1][1] == "1",
            f"unexpected --no-headers output: {nh_lines}",
        )

        # 7. `--show-labels` and `-L tier`
        rsl = self.run_kubectl("get", "configmaps", "-n", self.ns, "-l", "tn=yes", "--show-labels")
        expect(rsl.returncode == 0 and "LABELS" in rsl.stdout and "tier=web,tn=yes" in rsl.stdout, rsl.stdout)
        rlc = self.run_kubectl("get", "configmaps", "-n", self.ns, "-l", "tn=yes", "-L", "tier")
        expect(rlc.returncode == 0 and "TIER" in rlc.stdout and "web" in rlc.stdout and "db" in rlc.stdout, rlc.stdout)

        # 8. `kubectl get --raw`
        rraw = self.run_kubectl("get", "--raw", f"/api/v1/namespaces/{self.ns}/configmaps/cm-a")
        expect(rraw.returncode == 0, f"kubectl get --raw failed: {rraw.stderr}")
        raw_doc = json.loads(rraw.stdout)
        expect(raw_doc["metadata"]["name"] == "cm-a" and raw_doc["data"] == {"a": "1", "b": "2"}, raw_doc)

        return "-o json/yaml/name/wide/custom-columns + --no-headers + --show-labels + -L + --raw OK"

    def run_all(self) -> bool:
        tests = [
            ("table-columns-all-35-phase1-kinds", self.test_01_table_columns_all_phase1_kinds),
            ("table-include-object-v1beta1-and-wire-accept", self.test_02_table_include_object_v1beta1_and_wire_accept),
            ("partial-object-metadata-single-and-list", self.test_03_partial_object_metadata_single_and_list),
            ("protobuf-qweights-gzip-and-406-415", self.test_04_protobuf_qweights_gzip_and_406_415),
            ("kubectl-output-formats-and-raw", self.test_05_kubectl_output_formats_and_raw),
        ]
        for name, fn in tests:
            self.check(name, fn)
        return self.failed == 0


def _phase1_table_negotiation_group():
    """Project `GROUPS["table-and-negotiation"]` onto Phase-1 apiserver built-in
    steps (excluding Phase-2 CRD steps and `requires=NODES` full-cluster steps),
    asserting exact disjoint step-ID accounting so new upstream steps are never
    silently skipped."""
    base = GROUPS["table-and-negotiation"]
    all_steps = base.build()
    all_ids_list = [s.id for s in all_steps]
    all_ids = frozenset(all_ids_list)
    expect(
        len(all_ids_list) == len(all_ids),
        f"GROUPS['table-and-negotiation'] has duplicate step IDs: {len(all_ids_list)} vs {len(all_ids)}",
    )
    expect(
        PHASE2_CRD_STEPS.isdisjoint(FULL_CLUSTER_NODES_STEPS),
        "PHASE2_CRD_STEPS and FULL_CLUSTER_NODES_STEPS must be disjoint",
    )
    missing_crd = sorted(PHASE2_CRD_STEPS - all_ids)
    expect(not missing_crd, f"GROUPS['table-and-negotiation'] missing expected Phase-2 CRD steps: {missing_crd}")
    missing_nodes = sorted(FULL_CLUSTER_NODES_STEPS - all_ids)
    expect(not missing_nodes, f"GROUPS['table-and-negotiation'] missing expected NODES steps: {missing_nodes}")

    # Verify every step in FULL_CLUSTER_NODES_STEPS genuinely requires NODES.
    steps_by_id = {s.id: s for s in all_steps}
    bad_nodes = sorted(sid for sid in FULL_CLUSTER_NODES_STEPS if not (NODES <= steps_by_id[sid].requires))
    expect(not bad_nodes, f"FULL_CLUSTER_NODES_STEPS contains non-NODES step(s): {bad_nodes}")

    excluded = PHASE2_CRD_STEPS | FULL_CLUSTER_NODES_STEPS
    phase1_steps = [s for s in all_steps if s.id not in excluded]
    registry_phase1_ids = frozenset(s.id for s in phase1_steps)
    expect(
        registry_phase1_ids == PHASE1_EXPECTED_STEPS,
        f"Phase-1 registry steps drifted from independent 43-step baseline: "
        f"missing={sorted(PHASE1_EXPECTED_STEPS - registry_phase1_ids)} "
        f"extra={sorted(registry_phase1_ids - PHASE1_EXPECTED_STEPS)}",
    )
    expect(
        len(phase1_steps) == len(all_steps) - len(excluded) == 43,
        f"Phase-1 step filter mismatch: kept {len(phase1_steps)} of {len(all_steps)}",
    )
    return dataclasses.replace(base, build=lambda: phase1_steps, uses_crd=False), PHASE1_EXPECTED_STEPS


def run_registered_table_negotiation_group(
    server: HarnessServer,
    slots: list[str],
    bins: dict[str, tuple[str, Path]],
    versions: dict,
    workdir: Path,
    guard: SignalGuard,
    *,
    verbose: bool = False,
) -> tuple[int, int, list[str]]:
    """Execute the repository's registered `table-and-negotiation` capability
    group (`--profile apiserver`, all Phase-1 built-in steps) verbatim against
    the live `HarnessServer` for every selected kubectl slot."""
    group, expected_step_ids = _phase1_table_negotiation_group()
    skew_work = workdir / "skew-table-negotiation-work"
    skew_out = workdir / "skew-table-negotiation-out"
    skew_work.mkdir(parents=True, exist_ok=True)
    skew_out.mkdir(parents=True, exist_ok=True)

    aux_kubectl = bins[slots[0]][1]
    skew_bins = {f"kubectl@{s}": bins[s][1] for s in slots}
    skew_client = KubeClient(
        aux_kubectl,
        server.kubeconfig,
        skew_work,
        env=base_env(skew_work / "client-home"),
    )
    facts = _server_facts(aux_kubectl, server.kubeconfig, base_env(skew_work / "facts-home"))
    owner = RunOwner(skew_client)
    skew_args = argparse.Namespace(
        profile="apiserver",
        helm_kubectl=slots[0],
        namespace="skew",
        workdir=skew_work,
        images={k: v for k, v in versions["images"].items() if k != "comment"},
        verbose=verbose,
        keep_namespaces=False,
        reclaim_stale_namespaces=False,
        fail_fast=False,
        keep_workdir=False,
    )
    plan = [(group, slot) for slot in slots]
    print(
        f"==> [test-kubectl-table-and-negotiation] running registered skew-harness group '{group.name}' "
        f"(--profile apiserver; {len(expected_step_ids)} Phase-1 built-in steps/slot; "
        f"{len(PHASE2_CRD_STEPS)} Phase-2 CRD + {len(FULL_CLUSTER_NODES_STEPS)} NODES steps separated)",
        flush=True,
    )
    results, interrupted = execute_plan(
        plan,
        skew_args,
        skew_bins,
        server.kubeconfig,
        skew_client,
        facts,
        versions,
        skew_out,
        owner,
        guard,
    )
    if interrupted is not None:
        raise interrupted

    summary = {
        "profile": "apiserver",
        "server": {"version": facts.get("serverVersion")},
        "results": results,
        "overall": overall_status(results),
        **({"cleanup_errors": owner.errors} if owner.errors else {}),
    }
    print(render_table(summary), flush=True)

    passed = 0
    failed = 0
    failures: list[str] = []
    if len(results) != len(slots):
        failed += 1
        failures.append(f"skew-table-negotiation: expected {len(slots)} slot results, got {len(results)}")

    seen_clients: set[str] = set()
    for row in results:
        client_id = row["client"]
        seen_clients.add(client_id)
        ver = row["version"]
        passed += int(row["pass"])
        skipped = int(row.get("skip", 0))
        transcript_path = skew_out / group.name / f"{client_id}.json"
        step_failures = 0
        passed_ids: set[str] = set()
        failed_ids: set[str] = set()
        skipped_ids: set[str] = set()
        if not transcript_path.is_file():
            step_failures += 1
            failures.append(f"{client_id} ({ver}) skew-table-negotiation missing transcript: {transcript_path}")
        else:
            transcript = json.loads(transcript_path.read_text())
            if transcript.get("error"):
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-table-negotiation prepare: {transcript['error']}")
            for step in transcript.get("steps", []):
                step_id = str(step.get("id", ""))
                status = step.get("status")
                if status == "pass":
                    if step_id in passed_ids:
                        step_failures += 1
                        failures.append(f"{client_id} ({ver}) skew-table-negotiation/{step_id}: duplicate passing step")
                    passed_ids.add(step_id)
                elif status == "fail":
                    failed_ids.add(step_id)
                    step_failures += 1
                    bad_checks = [
                        f"{c['check']} ({c.get('detail', '')})".strip()
                        for c in step.get("checks", [])
                        if not c.get("ok")
                    ]
                    err_snip = str(step.get("stderr") or "").strip().replace("\n", " | ")[:240]
                    detail = "; ".join(bad_checks) if bad_checks else "step failed"
                    if err_snip:
                        detail = f"{detail} [stderr: {err_snip}]"
                    failures.append(f"{client_id} ({ver}) skew-table-negotiation/{step_id}: {detail}")
                elif status == "skip":
                    skipped_ids.add(step_id)
                    step_failures += 1
                    reason = str(step.get("reason") or step.get("skip_reason") or "").strip()
                    suffix = f" ({reason})" if reason else ""
                    failures.append(f"{client_id} ({ver}) skew-table-negotiation/{step_id}: unexpectedly skipped{suffix}")
                else:
                    step_failures += 1
                    failures.append(f"{client_id} ({ver}) skew-table-negotiation/{step_id}: unexpected status {status!r}")
            unaccounted_missing = sorted(expected_step_ids - passed_ids - failed_ids - skipped_ids)
            if unaccounted_missing:
                step_failures += len(unaccounted_missing)
                failures.append(
                    f"{client_id} ({ver}) skew-table-negotiation missing expected step(s): {unaccounted_missing}"
                )
            unexpected_passed = sorted(passed_ids - expected_step_ids)
            if unexpected_passed:
                step_failures += len(unexpected_passed)
                failures.append(
                    f"{client_id} ({ver}) skew-table-negotiation unexpected step(s): {unexpected_passed}"
                )
        if row.get("cleanup_errors"):
            for ce in row["cleanup_errors"]:
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-table-negotiation cleanup: {ce}")
        if skipped != 0 and not skipped_ids:
            step_failures += skipped
            failures.append(f"{client_id} ({ver}) skew-table-negotiation reported {skipped} skipped step(s)")
        if (
            row["status"] != "PASS"
            or skipped != 0
            or int(row["pass"]) != len(expected_step_ids)
            or passed_ids != expected_step_ids
        ):
            if step_failures == 0:
                step_failures = max(1, int(row["fail"]), skipped)
                failures.append(
                    f"{client_id} ({ver}) skew-table-negotiation status={row['status']} "
                    f"(pass={row['pass']}/{len(expected_step_ids)}, fail={row['fail']}, skip={skipped})"
                )
        failed += step_failures

    expected_clients = {f"kubectl-{s}" for s in slots}
    if seen_clients != expected_clients:
        failed += 1
        failures.append(
            f"skew-table-negotiation client set mismatch: expected={sorted(expected_clients)} got={sorted(seen_clients)}"
        )

    if summary["overall"] != "PASS" and failed == 0:
        failed += 1
        failures.append(f"skew-table-negotiation overall status={summary['overall']}")

    return passed, failed, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RustKube Phase-1 test-kubectl-table-and-negotiation gate")
    ap.add_argument("--harness-bin", required=True, help="Path to built rk-apiserver client_go_harness binary")
    ap.add_argument("--kubectl", help="Comma-separated kubectl minor slots (default: all pinned in versions.json)")
    ap.add_argument("--cache-dir", default=str(skew_install.default_cache_dir()), help="Pinned binary cache directory")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose output for registered skew-harness steps")
    args = ap.parse_args(argv)

    _verify_checked_in_goldens()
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

    with SignalGuard() as guard:
        try:
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-table-negotiation-") as td:
                workdir = Path(td)
                with HarnessServer(Path(args.harness_bin), workdir, guard=guard) as server:
                    print(
                        f"==> [test-kubectl-table-and-negotiation] live rk-apiserver (RBAC + admission) ready at {server.url}",
                        flush=True,
                    )
                    for idx, slot in enumerate(slots):
                        ver, kbin = bins[slot]
                        print(
                            f"==> [test-kubectl-table-and-negotiation] testing kubectl {slot} ({ver})",
                            flush=True,
                        )
                        runner = Runner(server, slot, idx, ver, kbin, workdir)
                        runner.run_all()
                        total_pass += runner.passed
                        total_fail += runner.failed
                        all_failures.extend(runner.failures)

                    skew_pass, skew_fail, skew_failures = run_registered_table_negotiation_group(
                        server,
                        slots,
                        bins,
                        versions,
                        workdir,
                        guard,
                        verbose=args.verbose,
                    )
                    total_pass += skew_pass
                    total_fail += skew_fail
                    all_failures.extend(skew_failures)
        except Interrupted as exc:
            with guard.deferred():
                kill_children()
            print(
                f"test-kubectl-table-and-negotiation: interrupted by {signal.Signals(exc.signum).name}; "
                "harness process group cleaned up",
                file=sys.stderr,
                flush=True,
            )
            return exc.exit_code

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}" for s in slots)
    print(
        f"==> [test-kubectl-table-and-negotiation] summary: {total_pass} passed, {total_fail} failed ({elapsed}s) "
        f"[{tested}]"
    )
    if all_failures:
        print("FAILURES:", file=sys.stderr)
        for f in all_failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
