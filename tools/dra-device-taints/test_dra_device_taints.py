#!/usr/bin/env python3
"""`rk-scheduler-preemption-dra` DeviceTaintRules (KEP-5055) release gate.

Drives the shipped release `rustkube-server-single` binary (`server
--single-node --fake-runtime`: embedded scheduler, in-process
device-taint-eviction controller, default-on upstream in v1.37) with the
real, sha256-pinned upstream `kubectl v1.37.3`:

  1. Discovery: `kubectl api-resources --api-group=resource.k8s.io` lists the
     cluster-scoped `devicetaintrules` with every verb.
  2. CRUD: create (status reset, `timeAdded` defaulted, generation 1), the
     `kubectl get` table (KEY / VALUE / EFFECT), a spec patch (generation 2),
     a `--subresource=status` patch that keeps the spec, an unsupported
     effect rejected with `422 Invalid`, delete.
  3. Allocation: a `NoSchedule` rule over the node's pool keeps an
     untolerating claim's pod pending while a tolerating claim is allocated;
     deleting the rule lets the pending pod bind.
  4. Eviction: a `NoExecute` rule evicts both bound pods
     (`DisruptionTarget=True`, `DeletionByDeviceTaintManager`) and the rule's
     `EvictionInProgress` condition ends `Completed`.
  5. `kubectl delete devicetaintrules --all` (deletecollection).

The server / kubectl harness is the `admission-psa-quota` gate's. Every
verdict uses `expect()` (never `assert`), so the gate is also run as
`PYTHONOPTIMIZE=1 tools/dra-device-taints/run.sh`. `--self-test` checks the
pure helpers offline (no server, no kubectl).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GATE = "dra-device-taints"
NS = "default"
DRIVER = "gpu.example.com"
TAINT_KEY = "example.com/unhealthy"
DISRUPTION_MESSAGE = "Device Taint manager: deleting due to NoExecute taint"
RULE_VERBS = {"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"}


def _load_harness():
    path = REPO_ROOT / "tools" / "admission-psa-quota" / "test_admission_psa_quota.py"
    spec = importlib.util.spec_from_file_location("rk_psa_quota_harness", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load the gate harness {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


H = _load_harness()
GateFailure = H.GateFailure
expect = H.expect
NODE = H.NODE_NAME
KUBECTL_VERSION = H.KUBECTL_VERSION


def log(msg: str) -> None:
    print(f"[{GATE}] {msg}", flush=True)


# ---------------------------------------------------------------------------
# Pure helpers (covered by --self-test)
# ---------------------------------------------------------------------------


def rule(name: str, effect: str, value: str = "true") -> dict:
    return {
        "apiVersion": "resource.k8s.io/v1", "kind": "DeviceTaintRule",
        "metadata": {"name": name},
        "spec": {
            "deviceSelector": {"driver": DRIVER, "pool": NODE},
            "taint": {"key": TAINT_KEY, "value": value, "effect": effect},
        },
    }


def claim(name: str, tolerations: list[dict]) -> dict:
    return {
        "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
        "metadata": {"name": name},
        "spec": {"devices": {"requests": [{"name": "gpu", "exactly": {
            "deviceClassName": "dtr-gpu", "tolerations": tolerations}}]}},
    }


def pod(name: str, claim_name: str) -> dict:
    return {
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
        "spec": {
            "automountServiceAccountToken": False,
            "terminationGracePeriodSeconds": 1,
            "resourceClaims": [{"name": "gpu", "resourceClaimName": claim_name}],
            "containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10",
                            "resources": {"claims": [{"name": "gpu"}]}}],
        },
    }


def condition(obj: dict, ty: str) -> dict | None:
    for c in obj.get("status", {}).get("conditions", None) or []:
        if c.get("type") == ty:
            return c
    return None


def api_resource_rows(wide: str) -> dict[str, list[str]]:
    """`kubectl api-resources -o wide` rows by name: `[namespaced, kind, verbs…]`."""
    lines = [ln for ln in wide.splitlines() if ln.strip()]
    if not lines:
        return {}
    header = lines[0]
    cols = ["NAME", "SHORTNAMES", "APIVERSION", "NAMESPACED", "KIND", "VERBS"]
    starts = [header.find(c) for c in cols]
    out: dict[str, list[str]] = {}
    for ln in lines[1:]:
        fields = []
        for i, s in enumerate(starts):
            end = starts[i + 1] if i + 1 < len(starts) else None
            seg = ln[s:end] if s >= 0 else ""
            fields.append(seg.strip())
        name, _short, _gv, namespaced, kind, verbs = fields[:6]
        out[name] = [namespaced, kind, *verbs.strip("[]").replace(",", " ").split()]
    return out


def self_test() -> int:
    failed = False
    try:
        expect(False, "boom")
        failed = True
    except GateFailure as e:
        expect(str(e) == "boom", e)
    expect(not failed, "expect() must raise even under PYTHONOPTIMIZE")
    r = rule("r", "NoExecute")
    expect(r["spec"]["taint"] == {"key": TAINT_KEY, "value": "true", "effect": "NoExecute"}, r)
    expect(r["spec"]["deviceSelector"]["pool"] == NODE, r)
    c = claim("c", [{"key": TAINT_KEY, "operator": "Exists", "effect": "NoSchedule"}])
    expect(c["spec"]["devices"]["requests"][0]["exactly"]["tolerations"][0]["effect"] == "NoSchedule", c)
    p = pod("p", "c")
    expect(p["spec"]["resourceClaims"][0]["resourceClaimName"] == "c", p)
    obj = {"status": {"conditions": [{"type": "A"}, {"type": "EvictionInProgress", "reason": "Completed"}]}}
    expect((condition(obj, "EvictionInProgress") or {}).get("reason") == "Completed", obj)
    expect(condition({"status": {}}, "X") is None, "no conditions")
    wide = (
        "NAME                      SHORTNAMES   APIVERSION           NAMESPACED   KIND              VERBS\n"
        "devicetaintrules                       resource.k8s.io/v1   false        DeviceTaintRule   "
        "[create delete deletecollection get list patch update watch]\n"
        "resourceclaims                         resource.k8s.io/v1   true         ResourceClaim     [get]\n"
    )
    rows = api_resource_rows(wide)
    expect(rows["devicetaintrules"][:2] == ["false", "DeviceTaintRule"], rows)
    expect(set(rows["devicetaintrules"][2:]) == RULE_VERBS, rows)
    expect(rows["resourceclaims"] == ["true", "ResourceClaim", "get"], rows)
    # kubectl v1.37 prints the verbs comma-separated.
    rows = api_resource_rows(wide.replace("[create delete deletecollection get list patch update watch]",
                                          "create,delete,deletecollection,get,list,patch,update,watch"))
    expect(set(rows["devicetaintrules"][2:]) == RULE_VERBS, rows)
    log("self-test OK")
    return 0


# ---------------------------------------------------------------------------
# Live suite
# ---------------------------------------------------------------------------


class Suite:
    def __init__(self, server, k):
        self.server = server
        self.k = k
        self.results: list[tuple[str, str]] = []

    def check(self, name: str, fn) -> None:
        t0 = time.monotonic()
        fn()
        self.results.append((name, f"{time.monotonic() - t0:.2f}s"))
        log(f"PASS {name}")

    def apply(self, doc: dict) -> None:
        self.k.ok("create", "-f", "-", stdin=doc)

    def get(self, *args: str) -> dict:
        return self.k.get_json(*args)

    def try_get(self, *args: str) -> dict | None:
        r = self.k.run("get", *args, "-o", "json")
        return json.loads(r.stdout) if r.returncode == 0 else None

    # 1 ---------------------------------------------------------------------
    def discovery(self) -> None:
        v = json.loads(self.k.ok("version", "-o", "json").stdout)
        expect(v["clientVersion"]["gitVersion"] == KUBECTL_VERSION, v["clientVersion"])
        rows = api_resource_rows(self.k.ok("api-resources", "--api-group=resource.k8s.io", "-o", "wide").stdout)
        dtr = rows.get("devicetaintrules")
        expect(dtr is not None, f"devicetaintrules missing from api-resources: {rows}")
        expect(dtr[:2] == ["false", "DeviceTaintRule"], dtr)
        expect(set(dtr[2:]) == RULE_VERBS, dtr)
        raw = json.loads(self.k.ok("get", "--raw", "/apis/resource.k8s.io/v1").stdout)
        names = {r["name"] for r in raw["resources"]}
        expect({"devicetaintrules", "devicetaintrules/status"} <= names, names)

    # 2 ---------------------------------------------------------------------
    def crud(self) -> None:
        self.apply(rule("dtr-crud", "NoSchedule"))
        got = self.get("devicetaintrule", "dtr-crud")
        expect(got["metadata"]["generation"] == 1, got)
        expect(got["spec"]["taint"].get("timeAdded"), f"timeAdded not defaulted: {got}")
        expect("namespace" not in got["metadata"], got)
        table = self.k.ok("get", "devicetaintrules").stdout
        header = table.splitlines()[0].split()
        expect(header[:4] == ["NAME", "KEY", "VALUE", "EFFECT"], table)
        expect(any(ln.split()[:4] == ["dtr-crud", TAINT_KEY, "true", "NoSchedule"] for ln in table.splitlines()),
               table)
        self.k.ok("patch", "devicetaintrule", "dtr-crud", "--type=merge",
                  "-p", json.dumps({"spec": {"taint": {"value": "v2"}}}))
        got = self.get("devicetaintrule", "dtr-crud")
        expect(got["metadata"]["generation"] == 2 and got["spec"]["taint"]["value"] == "v2", got)
        status = {"status": {"conditions": [{
            "type": "Example", "status": "True", "reason": "Manual", "message": "set by kubectl",
            "lastTransitionTime": "2026-01-01T00:00:00Z"}]},
            "spec": {"taint": {"value": "ignored"}}}
        self.k.ok("patch", "devicetaintrule", "dtr-crud", "--subresource=status", "--type=merge",
                  "-p", json.dumps(status))
        got = self.get("devicetaintrule", "dtr-crud")
        expect(got["spec"]["taint"]["value"] == "v2", f"status write changed the spec: {got}")
        expect((condition(got, "Example") or {}).get("message") == "set by kubectl", got)
        expect(got["metadata"]["generation"] == 2, got)
        r = self.k.run("create", "-f", "-", "-v=6", stdin=rule("dtr-bad", "PreferNoSchedule"))
        expect(r.returncode != 0, f"unsupported effect accepted: {r.stdout}")
        expect(422 in H.response_codes(r.stderr), H.response_codes(r.stderr))
        # kubectl renders a `422` as `The <Kind> "<name>" is invalid: …`.
        err = [ln for ln in r.stderr.splitlines() if 'The DeviceTaintRule "dtr-bad" is invalid: ' in ln]
        expect(err and 'spec.taint.effect: Unsupported value: "PreferNoSchedule"' in err[0], r.stderr[-2000:])
        self.k.ok("delete", "devicetaintrule", "dtr-crud")
        H.wait_until("dtr-crud gone", 30, lambda: self.try_get("devicetaintrule", "dtr-crud") is None)

    # 3 ---------------------------------------------------------------------
    def no_schedule(self) -> None:
        H.wait_until(f"serviceaccount {NS}/default", 60,
                     lambda: self.k.run("get", "serviceaccount", "default", "-n", NS).returncode == 0)
        self.apply({"apiVersion": "resource.k8s.io/v1", "kind": "DeviceClass", "metadata": {"name": "dtr-gpu"},
                    "spec": {"selectors": [{"cel": {"expression": f'device.driver == "{DRIVER}"'}}]}})
        self.apply({"apiVersion": "resource.k8s.io/v1", "kind": "ResourceSlice",
                    "metadata": {"name": "dtr-node-gpu"},
                    "spec": {"driver": DRIVER, "nodeName": NODE,
                             "pool": {"name": NODE, "generation": 1, "resourceSliceCount": 1},
                             "devices": [{"name": "gpu-0"}, {"name": "gpu-1"}]}})
        self.apply(rule("dtr-noschedule", "NoSchedule"))
        # The controller's status write proves the rule reached the informers.
        H.wait_until("dtr-noschedule OtherEffect status", 30, lambda: (condition(
            self.get("devicetaintrule", "dtr-noschedule"), "EvictionInProgress") or {}).get("reason")
            == "OtherEffect")
        self.k.ok("create", "-n", NS, "-f", "-", stdin=claim("dtr-plain", []))
        self.k.ok("create", "-n", NS, "-f", "-", stdin=claim(
            "dtr-tolerant", [{"key": TAINT_KEY, "operator": "Exists", "effect": "NoSchedule"}]))
        self.k.ok("create", "-n", NS, "-f", "-", stdin=pod("dtr-plain", "dtr-plain"))
        self.k.ok("create", "-n", NS, "-f", "-", stdin=pod("dtr-tolerant", "dtr-tolerant"))
        H.wait_until("dtr-tolerant bound", 60,
                     lambda: self.get("pod", "dtr-tolerant", "-n", NS)["spec"].get("nodeName") == NODE)
        tolerant = self.get("resourceclaim", "dtr-tolerant", "-n", NS)
        results = tolerant.get("status", {}).get("allocation", {}).get("devices", {}).get("results", [])
        expect(len(results) == 1 and results[0]["pool"] == NODE, tolerant)
        time.sleep(3)
        plain = self.get("pod", "dtr-plain", "-n", NS)
        expect(not plain["spec"].get("nodeName"), f"untolerated NoSchedule taint ignored: {plain}")
        plain_claim = self.get("resourceclaim", "dtr-plain", "-n", NS)
        expect("allocation" not in plain_claim.get("status", {}), plain_claim)
        self.k.ok("delete", "devicetaintrule", "dtr-noschedule")
        H.wait_until("dtr-plain bound after the rule is deleted", 60,
                     lambda: self.get("pod", "dtr-plain", "-n", NS)["spec"].get("nodeName") == NODE)

    # 4 ---------------------------------------------------------------------
    def no_execute(self) -> None:
        self.apply(rule("dtr-noexecute", "NoExecute"))

        def evicted(name: str) -> bool:
            p = self.try_get("pod", name, "-n", NS)
            if p is None:
                return True
            if not p["metadata"].get("deletionTimestamp"):
                return False
            c = condition(p, "DisruptionTarget") or {}
            expect(c.get("status") == "True" and c.get("reason") == "DeletionByDeviceTaintManager"
                   and c.get("message") == DISRUPTION_MESSAGE, f"eviction without DisruptionTarget: {p}")
            return True

        for name in ("dtr-plain", "dtr-tolerant"):
            H.wait_until(f"{name} evicted", 60, lambda name=name: evicted(name))
        H.wait_until("dtr-noexecute Completed", 90, lambda: (lambda c: c.get("reason") == "Completed"
                     and c.get("message") == "2 pods evicted since starting the controller.")(
            condition(self.get("devicetaintrule", "dtr-noexecute"), "EvictionInProgress") or {}))

    # 5 ---------------------------------------------------------------------
    def delete_collection(self) -> None:
        self.apply(rule("dtr-none", "None"))
        self.k.ok("delete", "devicetaintrules", "--all")
        H.wait_until("every rule deleted", 30,
                     lambda: self.get("devicetaintrules").get("items") == [])

    def run_all(self) -> None:
        self.check("discovery", self.discovery)
        self.check("crud-status-validation", self.crud)
        self.check("no-schedule-allocation", self.no_schedule)
        self.check("no-execute-eviction", self.no_execute)
        self.check("deletecollection", self.delete_collection)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true", help="offline helper checks only")
    ap.add_argument("--server-bin", help="release rustkube-server-single binary")
    ap.add_argument("--kubectl", default=os.environ.get("KUBECTL"), help=f"kubectl {KUBECTL_VERSION} (default: pinned)")
    ap.add_argument("--work-dir", help="work directory (default: a fresh temp dir)")
    ap.add_argument("--keep", action="store_true", help="keep the work directory")
    ap.add_argument("--startup-timeout", type=float, default=H.DEFAULT_STARTUP_TIMEOUT_S)
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.server_bin:
        ap.error("--server-bin is required (or use --self-test)")
    server_bin = Path(args.server_bin).resolve()
    expect(server_bin.is_file() and os.access(server_bin, os.X_OK), f"not executable: {server_bin}")
    kubectl = H.resolve_kubectl(args.kubectl)
    work, work_parent = H.prepare_run_dir(args.work_dir)
    server = H.Server(server_bin, work, args.startup_timeout)
    k = H.Kubectl(kubectl, server, work)
    rc = 1
    try:
        server.start()
        H.wait_until("admin.kubeconfig", args.startup_timeout,
                     lambda: server.kubeconfig.is_file() or (not server.alive() and "exited"))
        expect(server.alive(), f"server exited during startup:\n{server.log_tail()}")
        H.wait_until("/readyz", args.startup_timeout,
                     lambda: k.run("get", "--raw", "/readyz", timeout=10).stdout.strip() == "ok")
        H.wait_until(f"node {NODE}", args.startup_timeout, lambda: k.run("get", "node", NODE).returncode == 0)
        suite = Suite(server, k)
        suite.run_all()
        expect(server.alive(), f"server died during the suite:\n{server.log_tail()}")
        print(json.dumps({"gate": GATE, "kubectl": KUBECTL_VERSION, "server": str(server_bin),
                          "checks": dict(suite.results), "result": "PASS"}, indent=2))
        rc = 0
    except GateFailure as e:
        log(f"FAIL: {e}")
        log(f"server log tail:\n{server.log_tail()}")
    finally:
        code = server.stop()
        if rc == 0 and code not in (0, None):
            log(f"FAIL: server exit code {code} after SIGTERM\n{server.log_tail()}")
            rc = 1
        if args.keep or rc != 0:
            log(f"work dir kept: {work}")
        else:
            H.cleanup_run_dir(work, work_parent)
    return rc


if __name__ == "__main__":
    sys.exit(main())
