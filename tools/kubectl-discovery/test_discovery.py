#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-discovery`: live unmodified `kubectl`
(v1.36 / v1.37 / v1.38 skew matrix) discovery & OpenAPI compatibility suite
against `rk-apiserver`.

Verifies every exit criterion of `test-kubectl-discovery`:
  1. `kubectl version --output=json` and text output against `/version`,
     including exact normalized match against K3s v1.37.3 goldens.
  2. `kubectl api-versions` exact match for all 10 Phase-1 served groups.
  3. `kubectl api-resources` across all 35 Phase-1 served resources (names,
     shortnames, APIVersion, Namespaced, Kind, Verbs, Categories, filtering,
     sorting) with exact comparison against K3s v1.37.3 goldens.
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
  6. Raw discovery (`/api`, `/apis`, `/apis/apps`, `/apis/apps/v1`, `/api/v1`)
     and OpenAPI v2/v3 wire semantics (aggregated JSON + protobuf, ETag/304,
     stale `?hash=` 301 redirect, 406 Not Acceptable).
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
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

sys.path.insert(0, str(SKEW_DIR))
from skewharness import install as skew_install  # noqa: E402
from skewharness.diffing import diff_step  # noqa: E402
from skewharness.groups.discovery import (  # noqa: E402
    AGG_ACCEPT,
    OPENAPI_V2_PB,
    OPENAPI_V2_PB_SERVED,
    _configmap_schema,
    _version,
)
from skewharness.kube import KubeClient  # noqa: E402
from skewharness.normalize import Normalizer  # noqa: E402

AGG_PROTO_ACCEPT = "application/vnd.kubernetes.protobuf;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList"
OPENAPI_V3_PB = "application/com.github.proto-openapi.spec.v3@v1.0+protobuf"
OPENAPI_V3_PB_SERVED = "application/com.github.proto-openapi.spec.v3.v1.0+protobuf"

SERVED_API_VERSIONS = [
    "apps/v1",
    "autoscaling/v1",
    "coordination.k8s.io/v1",
    "discovery.k8s.io/v1",
    "events.k8s.io/v1",
    "networking.k8s.io/v1",
    "policy/v1",
    "rbac.authorization.k8s.io/v1",
    "scheduling.k8s.io/v1",
    "v1",
]

CRUD_VERBS = "create,delete,deletecollection,get,list,patch,update,watch"
NS_VERBS = "create,delete,get,list,patch,update,watch"

# Exact upstream Kubernetes / K3s v1.37.3 contract for all 35 Phase-1 resources.
# Tuple: (name, shortnames, apiversion, namespaced, kind, verbs, categories)
EXPECTED_API_RESOURCES: list[tuple[str, str, str, str, str, str, str]] = [
    ("configmaps", "cm", "v1", "true", "ConfigMap", CRUD_VERBS, ""),
    ("endpoints", "ep", "v1", "true", "Endpoints", CRUD_VERBS, ""),
    ("events", "ev", "v1", "true", "Event", CRUD_VERBS, ""),
    ("limitranges", "limits", "v1", "true", "LimitRange", CRUD_VERBS, ""),
    ("namespaces", "ns", "v1", "false", "Namespace", NS_VERBS, ""),
    ("nodes", "no", "v1", "false", "Node", CRUD_VERBS, ""),
    ("persistentvolumeclaims", "pvc", "v1", "true", "PersistentVolumeClaim", CRUD_VERBS, ""),
    ("persistentvolumes", "pv", "v1", "false", "PersistentVolume", CRUD_VERBS, ""),
    ("pods", "po", "v1", "true", "Pod", CRUD_VERBS, "all"),
    ("podtemplates", "", "v1", "true", "PodTemplate", CRUD_VERBS, ""),
    ("replicationcontrollers", "rc", "v1", "true", "ReplicationController", CRUD_VERBS, "all"),
    ("resourcequotas", "quota", "v1", "true", "ResourceQuota", CRUD_VERBS, ""),
    ("secrets", "", "v1", "true", "Secret", CRUD_VERBS, ""),
    ("serviceaccounts", "sa", "v1", "true", "ServiceAccount", CRUD_VERBS, ""),
    ("services", "svc", "v1", "true", "Service", CRUD_VERBS, "all"),
    ("controllerrevisions", "", "apps/v1", "true", "ControllerRevision", CRUD_VERBS, ""),
    ("daemonsets", "ds", "apps/v1", "true", "DaemonSet", CRUD_VERBS, "all"),
    ("deployments", "deploy", "apps/v1", "true", "Deployment", CRUD_VERBS, "all"),
    ("replicasets", "rs", "apps/v1", "true", "ReplicaSet", CRUD_VERBS, "all"),
    ("statefulsets", "sts", "apps/v1", "true", "StatefulSet", CRUD_VERBS, "all"),
    ("horizontalpodautoscalers", "hpa", "autoscaling/v1", "true", "HorizontalPodAutoscaler", CRUD_VERBS, "all"),
    ("leases", "", "coordination.k8s.io/v1", "true", "Lease", CRUD_VERBS, ""),
    ("endpointslices", "", "discovery.k8s.io/v1", "true", "EndpointSlice", CRUD_VERBS, ""),
    ("events", "ev", "events.k8s.io/v1", "true", "Event", CRUD_VERBS, ""),
    ("ingressclasses", "", "networking.k8s.io/v1", "false", "IngressClass", CRUD_VERBS, ""),
    ("ingresses", "ing", "networking.k8s.io/v1", "true", "Ingress", CRUD_VERBS, ""),
    ("ipaddresses", "ip", "networking.k8s.io/v1", "false", "IPAddress", CRUD_VERBS, ""),
    ("networkpolicies", "netpol", "networking.k8s.io/v1", "true", "NetworkPolicy", CRUD_VERBS, ""),
    ("servicecidrs", "", "networking.k8s.io/v1", "false", "ServiceCIDR", CRUD_VERBS, ""),
    ("poddisruptionbudgets", "pdb", "policy/v1", "true", "PodDisruptionBudget", CRUD_VERBS, ""),
    ("clusterrolebindings", "", "rbac.authorization.k8s.io/v1", "false", "ClusterRoleBinding", CRUD_VERBS, ""),
    ("clusterroles", "", "rbac.authorization.k8s.io/v1", "false", "ClusterRole", CRUD_VERBS, ""),
    ("rolebindings", "", "rbac.authorization.k8s.io/v1", "true", "RoleBinding", CRUD_VERBS, ""),
    ("roles", "", "rbac.authorization.k8s.io/v1", "true", "Role", CRUD_VERBS, ""),
    ("priorityclasses", "pc", "scheduling.k8s.io/v1", "false", "PriorityClass", CRUD_VERBS, ""),
]


class HarnessServer:
    """Manages a live `rk-apiserver` (`client_go_harness`) subprocess."""

    def __init__(self, binary: Path, workdir: Path) -> None:
        self.binary = binary
        self.workdir = workdir
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.proc: subprocess.Popen[str] | None = None
        self.url = ""
        self.admin_url = ""

    def __enter__(self) -> HarnessServer:
        self.proc = subprocess.Popen(
            [str(self.binary), "--kubeconfig", str(self.kubeconfig)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if not line.startswith("READY "):
            stderr = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"harness failed to start: stdout={line!r} stderr={stderr!r}")
        info = json.loads(line.split("READY ", 1)[1])
        self.url = info["url"]
        self.admin_url = info["admin_url"]
        return self

    def __exit__(self, *exc) -> None:
        if self.proc is None:
            return
        try:
            if self.admin_url:
                self.admin_request("POST", "/shutdown")
            self.proc.wait(timeout=10)
        except Exception:  # noqa: BLE001 - ensure child is always reaped
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.proc.wait(timeout=5)
        finally:
            self.proc = None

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
        assert isinstance(data, list)
        return data


def parse_wide_table(text: str) -> list[tuple[str, str, str, str, str, str, str]]:
    """Parses `kubectl api-resources -o wide` fixed-width columns."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    assert lines, "empty api-resources table"
    header = lines[0]
    starts = [0] + [m.end() for m in re.finditer(r" {2,}", header)]
    names = [header[s:e].strip() for s, e in zip(starts, starts[1:] + [len(header)])]
    assert names == ["NAME", "SHORTNAMES", "APIVERSION", "NAMESPACED", "KIND", "VERBS", "CATEGORIES"], (
        f"unexpected api-resources -o wide header: {names}"
    )
    rows: list[tuple[str, str, str, str, str, str, str]] = []
    for ln in lines[1:]:
        cells = []
        for idx, s in enumerate(starts):
            e = starts[idx + 1] if idx + 1 < len(starts) else None
            cells.append((ln[s:e] if e is not None else ln[s:]).strip())
        rows.append(tuple(cells))  # type: ignore[arg-type]
    return rows


def load_golden(slot: str) -> dict[str, dict]:
    path = GOLDEN_K3S / f"kubectl-{slot}.json"
    if not path.is_file():
        raise FileNotFoundError(f"missing K3s golden transcript: {path}")
    data = json.loads(path.read_text())
    return {s["id"]: s for s in data["steps"]}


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
        assert r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}"
        doc = json.loads(r.stdout)
        cv, sv = doc["clientVersion"], doc["serverVersion"]
        assert cv["gitVersion"] == self.version, f"client gitVersion {cv['gitVersion']} != {self.version}"
        assert sv["major"] == "1", f"server major {sv['major']}"
        assert sv["minor"] == "37", f"server minor {sv['minor']}"
        assert sv["gitVersion"] == "v1.37.3", f"server gitVersion {sv['gitVersion']}"
        assert sv["emulationMajor"] == "1" and sv["emulationMinor"] == "37", f"emulation {sv}"
        assert sv["minCompatibilityMajor"] == "1" and sv["minCompatibilityMinor"] == "36", f"minCompat {sv}"
        self._assert_golden_stdout("version-json", _version(doc), "version -o json")

        rt = self.run_kubectl("version")
        assert rt.returncode == 0, f"version text rc={rt.returncode} stderr={rt.stderr}"
        assert "Client Version:" in rt.stdout and "Server Version:" in rt.stdout, rt.stdout
        return f"client={cv['gitVersion']} server={sv['gitVersion']}"

    def test_02_api_versions(self) -> str:
        r = self.run_kubectl("api-versions")
        assert r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}"
        got = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
        assert got == SERVED_API_VERSIONS, f"expected {SERVED_API_VERSIONS}, got {got}"
        return f"{len(got)} group-versions"

    def test_03_api_resources_all_served_groups(self) -> str:
        # Full table across all 10 served groups (35 resources).
        r = self.run_kubectl("api-resources", "-o", "wide")
        assert r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}"
        rows = parse_wide_table(r.stdout)
        assert rows == EXPECTED_API_RESOURCES, (
            f"api-resources -o wide mismatch:\n"
            f"  missing: {sorted(set(EXPECTED_API_RESOURCES) - set(rows))}\n"
            f"  extra:   {sorted(set(rows) - set(EXPECTED_API_RESOURCES))}\n"
            f"  order_equal={rows == EXPECTED_API_RESOURCES}"
        )

        # Row-for-row exact comparison against K3s v1.37.3 golden for served core/v1 resources.
        r_core = self.run_kubectl("api-resources", "--api-group=", "-o", "wide")
        assert r_core.returncode == 0, r_core.stderr
        core_rows = parse_wide_table(r_core.stdout)
        k3s_core_rows = {row[0]: row for row in parse_wide_table(self.golden["api-resources-core"]["stdout"])}
        for row in core_rows:
            assert row[0] in k3s_core_rows, f"core resource {row[0]} not in K3s golden"
            assert row == k3s_core_rows[row[0]], f"core resource {row[0]} mismatch vs K3s: got {row} want {k3s_core_rows[row[0]]}"

        # Exact K3s golden matches for served named groups.
        r_apps = self.run_kubectl("api-resources", "--api-group=apps", "-o", "name")
        assert r_apps.returncode == 0, r_apps.stderr
        self._assert_golden_stdout("api-resources-apps", r_apps.stdout, "api-resources apps")

        r_rbac = self.run_kubectl("api-resources", "--namespaced=false", "--api-group=rbac.authorization.k8s.io", "-o", "name")
        assert r_rbac.returncode == 0, r_rbac.stderr
        self._assert_golden_stdout("api-resources-cluster-rbac", r_rbac.stdout, "api-resources cluster rbac")

        r_net = self.run_kubectl("api-resources", "--api-group=networking.k8s.io", "--sort-by=name")
        assert r_net.returncode == 0, r_net.stderr
        self._assert_golden_stdout("api-resources-sorted", r_net.stdout, "api-resources networking sorted")

        # Categories=all & verbs filter.
        r_all = self.run_kubectl("api-resources", "--categories=all", "-o", "name")
        assert r_all.returncode == 0, r_all.stderr
        got_all = sorted(ln.strip() for ln in r_all.stdout.splitlines() if ln.strip())
        want_all = sorted([
            "pods",
            "replicationcontrollers",
            "services",
            "daemonsets.apps",
            "deployments.apps",
            "replicasets.apps",
            "statefulsets.apps",
            "horizontalpodautoscalers.autoscaling",
        ])
        assert got_all == want_all, f"categories=all: got {got_all} want {want_all}"

        r_verbs = self.run_kubectl("api-resources", "--verbs=list,watch", "--api-group=apps", "-o", "name")
        assert r_verbs.returncode == 0, r_verbs.stderr
        assert "deployments.apps" in r_verbs.stdout and "statefulsets.apps" in r_verbs.stdout, r_verbs.stdout
        return f"{len(rows)} resources exact vs K3s"

    def test_04_explain_pods_via_openapi_v3(self) -> str:
        self.server.clear_requests()
        r = self.run_kubectl("explain", "pods", "-v=6")
        assert r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}"
        for tok in ("KIND:       Pod", "VERSION:    v1", "apiVersion", "kind", "metadata", "<ObjectMeta>", "spec", "<PodSpec>", "status", "<PodStatus>"):
            assert tok in r.stdout, f"missing {tok!r} in explain pods"
        assert "/openapi/v3" in r.stderr and "/openapi/v3/api/v1?hash=" in r.stderr, f"kubectl -v=6 did not show OpenAPI v3: {r.stderr}"
        assert "/openapi/v2" not in r.stderr, f"unexpected OpenAPI v2 fallback: {r.stderr}"
        reqs = self.server.get_requests()
        assert any(q["target"].startswith("/openapi/v3?") and q["status"] == 200 for q in reqs), f"missing /openapi/v3 index request: {reqs}"
        assert any(q["target"].startswith("/openapi/v3/api/v1?hash=") and q["status"] == 200 for q in reqs), f"missing /openapi/v3/api/v1 request: {reqs}"
        assert not any(q["target"].startswith("/openapi/v2") for q in reqs), f"unexpected server /openapi/v2 request: {reqs}"
        return "OpenAPI v3 verified via -v=6 + server log"

    def test_05_explain_deployments_containers_via_openapi_v3(self) -> str:
        self.server.clear_requests()
        r = self.run_kubectl("explain", "deployments.spec.template.spec.containers", "-v=6")
        assert r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}"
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
            assert tok in r.stdout, f"missing {tok!r} in explain deployments.spec.template.spec.containers"
        assert "/openapi/v3/apis/apps/v1?hash=" in r.stderr, f"missing apps/v1 OpenAPI v3 fetch in stderr: {r.stderr}"
        reqs = self.server.get_requests()
        assert any(q["target"].startswith("/openapi/v3/apis/apps/v1?hash=") and q["status"] == 200 for q in reqs), reqs
        assert not any(q["target"].startswith("/openapi/v2") for q in reqs), reqs
        return f"{len(r.stdout)}B via /openapi/v3/apis/apps/v1"

    def test_06_explain_pods_recursive_via_openapi_v3(self) -> str:
        self.server.clear_requests()
        r = self.run_kubectl("explain", "pods", "--recursive", "-v=6")
        assert r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}"
        for tok in (
            "KIND:       Pod",
            "VERSION:    v1",
            "ownerReferences\t<[]OwnerReference>",
            "containers\t<[]Container> -required-",
            "containerPort\t<integer> -required-",
            "volumes\t<[]Volume>",
            "containerStatuses\t<[]ContainerStatus>",
        ):
            assert tok in r.stdout, f"missing {tok!r} in explain pods --recursive"
        assert "/openapi/v3/api/v1?hash=" in r.stderr, r.stderr
        reqs = self.server.get_requests()
        assert any(q["target"].startswith("/openapi/v3/api/v1?hash=") and q["status"] == 200 for q in reqs), reqs
        assert not any(q["target"].startswith("/openapi/v2") for q in reqs), reqs
        return f"{len(r.stdout.splitlines())} lines via OpenAPI v3"

    def test_07_explain_golden_and_all_served_groups(self) -> str:
        r_cm = self.run_kubectl("explain", "configmap")
        assert r_cm.returncode == 0, r_cm.stderr
        self._assert_golden_stdout("explain-configmap", r_cm.stdout, "explain configmap")

        r_cmr = self.run_kubectl("explain", "configmap", "--recursive")
        assert r_cmr.returncode == 0, r_cmr.stderr
        self._assert_golden_stdout("explain-recursive", r_cmr.stdout, "explain configmap --recursive")

        r_strat = self.run_kubectl("explain", "deployment.spec.strategy")
        assert r_strat.returncode == 0, r_strat.stderr
        for tok in ("GROUP:      apps", "KIND:       Deployment", "FIELD: strategy <DeploymentStrategy>", "rollingUpdate", "type"):
            assert tok in r_strat.stdout, f"missing {tok!r} in explain deployment.spec.strategy"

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
            assert rx.returncode == 0, f"explain {res_name} failed: {rx.stderr}"
            assert expect_kind in rx.stdout, f"explain {res_name} missing {expect_kind}: {rx.stdout[:300]}"

        r_bad = self.run_kubectl("explain", "nosuchkind")
        assert r_bad.returncode == 1, f"expected rc=1 for nosuchkind, got {r_bad.returncode}"
        assert r_bad.stderr == self.golden["explain-unknown"]["stderr"], (
            f"explain nosuchkind stderr mismatch: got {r_bad.stderr!r} want {self.golden['explain-unknown']['stderr']!r}"
        )
        return "configmap + recursive byte-exact vs K3s, 8 other groups + unknown kind OK"

    def test_08_explain_openapiv2_protobuf(self) -> str:
        self.server.clear_requests()
        r = self.run_kubectl("explain", "pods", "--output=plaintext-openapiv2", "-v=6")
        assert r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}"
        for tok in ("KIND:     Pod", "VERSION:  v1", "spec", "status", "metadata"):
            assert tok in r.stdout, f"missing {tok!r} in plaintext-openapiv2 output: {r.stdout[:300]}"
        reqs = self.server.get_requests()
        v2_reqs = [q for q in reqs if q["target"].startswith("/openapi/v2")]
        assert len(v2_reqs) == 1, f"expected 1 /openapi/v2 request, got {v2_reqs}"
        q = v2_reqs[0]
        assert q["status"] == 200, q
        assert q["content_type"] == OPENAPI_V2_PB_SERVED, q
        assert q["content_encoding"] == "gzip", q
        assert q["etag"].endswith('-gzip"'), q
        return "gnostic protobuf + gzip decoded cleanly"

    def test_09_discovery_cache_revalidation_etag_304(self) -> str:
        cdir = self.workdir / "shared-disco-cache"
        self.disco_cache = cdir

        # Run 1 (cold): 200 OK on /api and /apis with strong ETags.
        self.server.clear_requests()
        r1 = self.run_kubectl("api-resources", "-v=8", cache_dir=cdir)
        assert r1.returncode == 0, r1.stderr
        reqs1 = self.server.get_requests()
        api1 = [q for q in reqs1 if q["target"].startswith("/api?")]
        apis1 = [q for q in reqs1 if q["target"].startswith("/apis?")]
        assert len(api1) == 1 and api1[0]["status"] == 200 and api1[0]["etag"] and not api1[0]["if_none_match"], api1
        assert len(apis1) == 1 and apis1[0]["status"] == 200 and apis1[0]["etag"] and not apis1[0]["if_none_match"], apis1
        assert api1[0]["content_type"] == AGG_ACCEPT, api1
        assert apis1[0]["content_type"] == AGG_ACCEPT, apis1
        etag_api = api1[0]["etag"]
        etag_apis = apis1[0]["etag"]
        self.last_apis_etag = etag_apis

        # Run 2 (shared --cache-dir): kubectl sends If-None-Match -> server returns 304 Not Modified!
        self.server.clear_requests()
        r2 = self.run_kubectl("api-resources", "-v=8", cache_dir=cdir)
        assert r2.returncode == 0, r2.stderr
        assert r2.stdout == r1.stdout, "run 2 api-resources output differed from run 1"
        assert "X-From-Cache: 1" in r2.stderr, f"expected X-From-Cache: 1 in kubectl -v=8 stderr:\n{r2.stderr}"
        reqs2 = self.server.get_requests()
        api2 = [q for q in reqs2 if q["target"].startswith("/api?")]
        apis2 = [q for q in reqs2 if q["target"].startswith("/apis?")]
        assert len(api2) == 1 and api2[0]["status"] == 304 and api2[0]["if_none_match"] == etag_api, api2
        assert len(apis2) == 1 and apis2[0]["status"] == 304 and apis2[0]["if_none_match"] == etag_apis, apis2

        # Run 3 (--cached): offline disk cache -> 0 server requests!
        self.server.clear_requests()
        r3 = self.run_kubectl("api-resources", "--cached", "--api-group=apps", "-o", "name", "-v=6", cache_dir=cdir)
        assert r3.returncode == 0, r3.stderr
        self._assert_golden_stdout("disco-cache-warm", r3.stdout, "disco-cache-warm")
        reqs3 = self.server.get_requests()
        assert reqs3 == [], f"expected 0 server requests on --cached, got {reqs3}"
        return "/api 304, /apis 304, --cached 0 reqs"

    def test_10_openapi_cache_revalidation_etag_304(self) -> str:
        cdir = self.workdir / "shared-openapi-cache"

        # OpenAPI v3 cold run.
        self.server.clear_requests()
        r1 = self.run_kubectl("explain", "pods", "-v=8", cache_dir=cdir)
        assert r1.returncode == 0, r1.stderr
        reqs1 = self.server.get_requests()
        idx1 = [q for q in reqs1 if q["target"].startswith("/openapi/v3?")]
        doc1 = [q for q in reqs1 if q["target"].startswith("/openapi/v3/api/v1?hash=")]
        assert len(idx1) == 1 and idx1[0]["status"] == 200 and idx1[0]["etag"], idx1
        assert len(doc1) == 1 and doc1[0]["status"] == 200 and doc1[0]["cache_control"] == "public, immutable", doc1
        etag_v3_idx = idx1[0]["etag"]

        # OpenAPI v3 warm run: /openapi/v3 revalidates with If-None-Match -> 304;
        # /openapi/v3/api/v1?hash=... hits immutable cache with 0 server requests!
        self.server.clear_requests()
        r2 = self.run_kubectl("explain", "pods", "-v=8", cache_dir=cdir)
        assert r2.returncode == 0, r2.stderr
        assert r2.stdout == r1.stdout
        assert "X-From-Cache: 1" in r2.stderr, r2.stderr
        reqs2 = self.server.get_requests()
        idx2 = [q for q in reqs2 if q["target"].startswith("/openapi/v3?")]
        doc2 = [q for q in reqs2 if q["target"].startswith("/openapi/v3/api/v1")]
        assert len(idx2) == 1 and idx2[0]["status"] == 304 and idx2[0]["if_none_match"] == etag_v3_idx, idx2
        assert doc2 == [], f"expected 0 server requests for immutable ?hash= doc, got {doc2}"

        # OpenAPI v2 protobuf+gzip cold + warm run: If-None-Match with -gzip ETag -> 304!
        self.server.clear_requests()
        rv1 = self.run_kubectl("explain", "pods", "--output=plaintext-openapiv2", "-v=8", cache_dir=cdir)
        assert rv1.returncode == 0, rv1.stderr
        v2_1 = [q for q in self.server.get_requests() if q["target"].startswith("/openapi/v2")]
        assert len(v2_1) == 1 and v2_1[0]["status"] == 200 and v2_1[0]["etag"].endswith('-gzip"'), v2_1
        etag_v2 = v2_1[0]["etag"]

        self.server.clear_requests()
        rv2 = self.run_kubectl("explain", "pods", "--output=plaintext-openapiv2", "-v=8", cache_dir=cdir)
        assert rv2.returncode == 0, rv2.stderr
        assert rv2.stdout == rv1.stdout
        assert "X-From-Cache: 1" in rv2.stderr, rv2.stderr
        v2_2 = [q for q in self.server.get_requests() if q["target"].startswith("/openapi/v2")]
        assert len(v2_2) == 1 and v2_2[0]["status"] == 304 and v2_2[0]["if_none_match"] == etag_v2, v2_2
        return "/openapi/v3 304 + immutable hit, /openapi/v2 gzip 304"

    def test_11_live_catalog_rotation_invalidates_etag(self) -> str:
        cdir = self.disco_cache
        old_etag = self.last_apis_etag
        self.server.admin_request("POST", "/catalog/install-demo")
        try:
            # Stale cached ETag must return 200 with a rotated ETag and expose the new resource.
            self.server.clear_requests()
            r1 = self.run_kubectl("api-resources", "--api-group=discovery-demo.rustkube.dev", "-o", "name", cache_dir=cdir)
            assert r1.returncode == 0, r1.stderr
            assert r1.stdout == "widgets.discovery-demo.rustkube.dev\n", f"got {r1.stdout!r}"
            apis1 = [q for q in self.server.get_requests() if q["target"].startswith("/apis?")]
            assert len(apis1) == 1 and apis1[0]["status"] == 200 and apis1[0]["if_none_match"] == old_etag, apis1
            new_etag = apis1[0]["etag"]
            assert new_etag and new_etag != old_etag, "ETag did not rotate after catalog change"

            # Next call revalidates against the rotated ETag -> 304!
            self.server.clear_requests()
            r2 = self.run_kubectl("api-resources", "--api-group=discovery-demo.rustkube.dev", "-o", "name", cache_dir=cdir)
            assert r2.returncode == 0, r2.stderr
            assert r2.stdout == "widgets.discovery-demo.rustkube.dev\n"
            apis2 = [q for q in self.server.get_requests() if q["target"].startswith("/apis?")]
            assert len(apis2) == 1 and apis2[0]["status"] == 304 and apis2[0]["if_none_match"] == new_etag, apis2
        finally:
            self.server.admin_request("POST", "/catalog/uninstall-demo")
        return "200 on rotated ETag -> 304 on re-check"

    def test_12_raw_discovery_and_wire_negotiation(self) -> str:
        # Exact K3s golden matches on raw discovery & OpenAPI v3 core ConfigMap schema.
        r_api = self.run_kubectl("get", "--raw", "/api")
        assert r_api.returncode == 0, r_api.stderr
        raw_api = json.loads(r_api.stdout)
        assert "apiVersion" not in raw_api, f"/api must omit apiVersion: {raw_api}"
        raw_api.pop("serverAddressByClientCIDRs", None)
        self._assert_golden_stdout("raw-api", raw_api, "raw /api")

        r_apps = self.run_kubectl("get", "--raw", "/apis/apps")
        assert r_apps.returncode == 0, r_apps.stderr
        self._assert_golden_stdout("raw-apis-apps", json.loads(r_apps.stdout), "raw /apis/apps")

        r_apps_v1 = self.run_kubectl("get", "--raw", "/apis/apps/v1")
        assert r_apps_v1.returncode == 0, r_apps_v1.stderr
        self._assert_golden_stdout("raw-apis-apps-v1", json.loads(r_apps_v1.stdout), "raw /apis/apps/v1")

        r_core_v1 = self.run_kubectl("get", "--raw", "/api/v1")
        assert r_core_v1.returncode == 0, r_core_v1.stderr
        core_v1 = json.loads(r_core_v1.stdout)
        assert "apiVersion" not in core_v1, f"/api/v1 must omit apiVersion: {core_v1}"
        res_names = {r["name"] for r in core_v1["resources"]}
        for required in ("pods", "pods/status", "pods/binding", "pods/eviction", "namespaces/finalize", "configmaps"):
            assert required in res_names, f"/api/v1 missing {required}"

        r_v3_core = self.run_kubectl("get", "--raw", "/openapi/v3/api/v1")
        assert r_v3_core.returncode == 0, r_v3_core.stderr
        self._assert_golden_stdout("openapi-v3-core", _configmap_schema(json.loads(r_v3_core.stdout)), "openapi v3 ConfigMap")

        # Direct HTTPS checks: aggregated JSON & protobuf 200 -> 304 -> stale 200,
        # OpenAPI v2 JSON & protobuf 200 -> 304, OpenAPI v3 protobuf + stale ?hash= 301, 406.
        for path in ("/api", "/apis"):
            for accept in (AGG_ACCEPT, AGG_PROTO_ACCEPT):
                r = self.client.request("GET", path, headers={"Accept": accept})
                assert r.data["status"] == 200, (path, accept, r.data)
                assert r.headers.get("content-type") == accept, (path, accept, r.headers)
                etag = r.headers["etag"]
                r304 = self.client.request("GET", path, headers={"Accept": accept, "If-None-Match": etag})
                assert r304.data["status"] == 304, (path, accept, r304.data)
                rstale = self.client.request("GET", path, headers={"Accept": accept, "If-None-Match": '"stale"'})
                assert rstale.data["status"] == 200, (path, accept, rstale.data)

        for accept, want_ct in (("application/json", "application/json"), (OPENAPI_V2_PB, OPENAPI_V2_PB_SERVED)):
            r = self.client.request("GET", "/openapi/v2", headers={"Accept": accept})
            assert r.data["status"] == 200 and r.headers.get("content-type") == want_ct, (accept, r.headers)
            if accept == OPENAPI_V2_PB:
                defs = r.data["body"]["openapi"]["definitions"]
                assert "io.k8s.api.core.v1.ConfigMap" in defs, "ConfigMap missing from v2 protobuf"
            r304 = self.client.request("GET", "/openapi/v2", headers={"Accept": accept, "If-None-Match": r.headers["etag"]})
            assert r304.data["status"] == 304, (accept, r304.data)

        rv3_pb = self.client.request("GET", "/openapi/v3/apis/apps/v1", headers={"Accept": OPENAPI_V3_PB})
        assert rv3_pb.data["status"] == 200 and rv3_pb.headers.get("content-type") == OPENAPI_V3_PB_SERVED, rv3_pb.headers
        assert rv3_pb.raw and len(rv3_pb.raw) > 1000

        r301 = self.client.request("GET", "/openapi/v3/apis/apps/v1?hash=DEADBEEF", headers={"Accept": "application/json"})
        assert r301.data["status"] == 301 and r301.headers.get("location", "").startswith("/openapi/v3/apis/apps/v1?hash="), r301.headers

        r406 = self.client.request("GET", "/apis", headers={"Accept": "text/html"})
        assert r406.data["status"] == 406, r406.data
        return "raw goldens + agg JSON/PB + v2/v3 PB + 301 + 406"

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
