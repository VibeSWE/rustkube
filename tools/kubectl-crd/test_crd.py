#!/usr/bin/env python3
"""RustKube `test-kubectl-crd` gate.

Runs real pinned `kubectl` binaries against a live `rk-apiserver`
(`client_go_harness` with `RK_HARNESS_CRDS=1`) through the CRD lifecycle:

  1. `kubectl apply` a CRD: `Established=True` is observed (by
     `kubectl get crd`) within 1.0s of a monotonic clock read taken
     immediately before the create, and the custom resource is listable.
  2. `kubectl apply` custom resources (client-side, then `--server-side`),
     defaulting visible in `-o json`.
  3. `kubectl get` shows the priority-0 `additionalPrinterColumns`,
     `-o wide` adds the priority-1 ones; short names resolve.
  4. `kubectl delete crd` (waits for the cleanup finalizer) removes every
     custom resource; the resource type then disappears from discovery, and
     a recreated CRD of the same name (again `Established` within 1.0s)
     serves zero custom resources (`kubectl get <plural> -A`).

SIGTERM / SIGINT unwind normally, so the harness process group is always
stopped.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "kubectl-discovery"))
from test_discovery import HarnessServer, Runner, expect, skew_install  # noqa: E402

CRD_YAML = """\
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.example.com
spec:
  group: example.com
  scope: Namespaced
  names:
    plural: widgets
    singular: widget
    kind: Widget
    shortNames: [wd]
  versions:
  - name: v1
    served: true
    storage: true
    subresources:
      status: {}
    additionalPrinterColumns:
    - name: Size
      type: integer
      jsonPath: .spec.size
    - name: Color
      type: string
      jsonPath: .spec.color
      priority: 1
    - name: Age
      type: date
      jsonPath: .metadata.creationTimestamp
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            properties:
              size: {type: integer, minimum: 1, default: 3}
              color: {type: string}
          status:
            type: object
            properties:
              phase: {type: string}
"""

CRS_YAML = """\
apiVersion: example.com/v1
kind: Widget
metadata:
  name: alpha
  namespace: default
spec:
  size: 2
  color: blue
---
apiVersion: example.com/v1
kind: Widget
metadata:
  name: beta
  namespace: default
spec:
  color: green
"""

SSA_YAML = """\
apiVersion: example.com/v1
kind: Widget
metadata:
  name: gamma
  namespace: default
spec:
  size: 7
  color: red
"""


# Wall-clock budget from immediately before the CRD create until
# `Established=True` is observed by a client read.
ESTABLISHED_BUDGET_S = 1.0


class GateSignal(BaseException):
    """SIGTERM / SIGINT: unwinds through the harness context manager (a
    `BaseException`, so per-check `except Exception` cannot swallow it)."""

    def __init__(self, signum: int) -> None:
        super().__init__(signal.Signals(signum).name)
        self.code = 128 + signum


def on_signal(signum: int, _frame: object) -> None:
    raise GateSignal(signum)


class CrdRunner(Runner):
    """CRD lifecycle checks for one pinned kubectl slot."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.files = self.workdir / "manifests"
        self.files.mkdir(parents=True, exist_ok=True)
        for name, body in (("crd.yaml", CRD_YAML), ("crs.yaml", CRS_YAML), ("ssa.yaml", SSA_YAML)):
            (self.files / name).write_text(body)

    def kc(self, *args: str, timeout: float = 30) -> str:
        r = self.run_kubectl(*args, timeout=timeout)
        expect(r.returncode == 0, f"kubectl {' '.join(args)}: rc={r.returncode} stderr={r.stderr}")
        return r.stdout

    @staticmethod
    def rows(out: str) -> list[list[str]]:
        return [line.split() for line in out.strip().splitlines()]

    def established_after_create(self, t0: float) -> float:
        """Seconds (monotonic, sub-second precision) from `t0` — taken
        immediately before the CRD create — until `Established=True` (and
        `NamesAccepted=True`) is observed; fails as soon as more than
        `ESTABLISHED_BUDGET_S` elapsed without it (no `kubectl wait`)."""
        while True:
            crd = json.loads(self.kc("get", "crd", "widgets.example.com", "-o", "json"))
            dt = time.monotonic() - t0
            conds = {c["type"]: c for c in crd["status"].get("conditions", [])}
            est, names = conds.get("Established", {}), conds.get("NamesAccepted", {})
            if est.get("status") == "True" and names.get("status") == "True":
                expect(
                    dt <= ESTABLISHED_BUDGET_S,
                    f"Established observed {dt:.3f}s after the create began (> {ESTABLISHED_BUDGET_S}s)",
                )
                return dt
            expect(
                dt <= ESTABLISHED_BUDGET_S,
                f"not Established {dt:.3f}s after the create began: {list(conds.values())}",
            )

    def test_01_apply_crd_served_within_1s(self) -> str:
        t0 = time.monotonic()
        self.kc("apply", "-f", str(self.files / "crd.yaml"))
        est_dt = self.established_after_create(t0)
        out = self.kc("get", "widgets", "-n", "default", "-o", "json")
        expect(json.loads(out)["kind"] == "List", out)
        return f"Established observed {est_dt:.3f}s after the create began (<= {ESTABLISHED_BUDGET_S}s); CRs listable"

    def test_02_apply_custom_resources(self) -> str:
        self.kc("apply", "-f", str(self.files / "crs.yaml"))
        self.kc("apply", "--server-side", "--field-manager=gate", "-f", str(self.files / "ssa.yaml"))
        beta = json.loads(self.kc("get", "widget", "beta", "-n", "default", "-o", "json"))
        expect(beta["spec"].get("size") == 3, f"default not applied: {beta['spec']}")
        gamma = json.loads(self.kc("get", "widget", "gamma", "-n", "default", "-o", "json", "--show-managed-fields"))
        managers = {m["manager"] for m in gamma["metadata"].get("managedFields", [])}
        expect("gate" in managers, f"managedFields={managers}")
        return "client-side + server-side apply, defaulting"

    def test_03_printer_columns(self) -> str:
        rows = self.rows(self.kc("get", "widgets", "-n", "default"))
        expect(rows[0] == ["NAME", "SIZE", "AGE"], f"headers={rows[0]}")
        got = {r[0]: r[1] for r in rows[1:]}
        expect(got == {"alpha": "2", "beta": "3", "gamma": "7"}, f"rows={rows}")
        wide = self.rows(self.kc("get", "widgets", "-n", "default", "-o", "wide"))
        expect(wide[0] == ["NAME", "SIZE", "COLOR", "AGE"], f"wide headers={wide[0]}")
        got = {r[0]: (r[1], r[2]) for r in wide[1:]}
        expect(
            got == {"alpha": ("2", "blue"), "beta": ("3", "green"), "gamma": ("7", "red")},
            f"wide rows={wide}",
        )
        short = self.rows(self.kc("get", "wd", "alpha", "-n", "default"))
        expect(short[1][:2] == ["alpha", "2"], f"short name rows={short}")
        return "get: NAME SIZE AGE; -o wide: NAME SIZE COLOR AGE; shortName wd"

    def test_04_delete_crd_finalizes(self) -> str:
        t0 = time.monotonic()
        self.kc("delete", "crd", "widgets.example.com", "--timeout=20s", timeout=30)
        dt = time.monotonic() - t0
        r = self.run_kubectl("get", "crd", "widgets.example.com")
        expect(r.returncode != 0 and "NotFound" in r.stderr, f"crd still present: {r.stdout} {r.stderr}")
        r = self.run_kubectl("get", "widgets", "-n", "default")
        expect(
            r.returncode != 0 and "the server doesn't have a resource type" in r.stderr,
            f"widgets still served: rc={r.returncode} {r.stdout} {r.stderr}",
        )
        # A recreated CRD of the same name starts empty: nothing survived the
        # finalization (or was written by a create racing it).
        t0 = time.monotonic()
        self.kc("apply", "-f", str(self.files / "crd.yaml"))
        est_dt = self.established_after_create(t0)
        items = json.loads(self.kc("get", "widgets", "-A", "-o", "json"))["items"]
        expect(items == [], f"recreated CRD serves leftovers: {[i['metadata']['name'] for i in items]}")
        self.kc("delete", "crd", "widgets.example.com", "--timeout=20s", timeout=30)
        return (
            f"CRD + 3 CRs finalized in {dt:.2f}s; type unregistered; recreated CRD "
            f"Established in {est_dt:.3f}s, lists 0 items"
        )

    def run_all(self) -> None:
        # Only this gate's checks (not the inherited discovery ones).
        for name in sorted(n for n in vars(CrdRunner) if n.startswith("test_")):
            self.check(name, getattr(self, name))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RustKube test-kubectl-crd gate")
    ap.add_argument("--harness-bin", required=True, help="Path to built rk-apiserver client_go_harness binary")
    ap.add_argument("--kubectl", help="Comma-separated kubectl minor slots (default: all pinned in versions.json)")
    ap.add_argument("--cache-dir", default=str(skew_install.default_cache_dir()), help="Pinned binary cache directory")
    args = ap.parse_args(argv)

    versions = skew_install.load_versions()
    slots = args.kubectl.split(",") if args.kubectl else list(versions["kubectl"])
    cache = Path(args.cache_dir)
    bins = {s: (versions["kubectl"][s]["version"], skew_install.resolve(cache, "kubectl", s)) for s in slots}

    passed = failed = 0
    failures: list[str] = []
    t0 = time.monotonic()
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    try:
        with tempfile.TemporaryDirectory(prefix="rk-kubectl-crd-") as td:
            workdir = Path(td)
            with HarnessServer(Path(args.harness_bin), workdir) as server:
                print(f"==> [test-kubectl-crd] live rk-apiserver ready at {server.url}")
                for slot in slots:
                    ver, kbin = bins[slot]
                    print(f"==> [test-kubectl-crd] testing kubectl {slot} ({ver})")
                    runner = CrdRunner(server, slot, ver, kbin, workdir)
                    runner.run_all()
                    passed += runner.passed
                    failed += runner.failed
                    failures.extend(runner.failures)
    except GateSignal as sig:
        # The harness process group was stopped by the context managers.
        print(f"==> [test-kubectl-crd] interrupted by {sig}", file=sys.stderr)
        return sig.code
    elapsed = round(time.monotonic() - t0, 2)
    print(f"==> [test-kubectl-crd] summary: {passed} passed, {failed} failed ({elapsed}s)")
    if failures:
        print("FAILURES:", file=sys.stderr)
        for f in failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
