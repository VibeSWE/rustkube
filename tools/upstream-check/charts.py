"""Render pinned charts once and compare dry-run acceptance in a disposable pair."""
import functools
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import yaml

base = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("compare", base / "compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


@functools.lru_cache(maxsize=128)
def resources(client, version):
    path = ("/api/" if version == "v1" else "/apis/") + version
    status, listing = client.call("GET", path)
    if status == 404:
        return {}
    if status != 200:
        raise RuntimeError((path, status))
    return {r["kind"]: (path, r) for r in listing["resources"] if "/" not in r["name"]}


def submit(client, obj):
    entry = resources(client, obj["apiVersion"]).get(obj["kind"])
    if not entry:
        return "undiscovered"
    path, resource = entry
    if resource["namespaced"]:
        path += "/namespaces/" + obj["metadata"].get("namespace", "default")
    status, result = client.call("POST", path + "/" + resource["name"] + "?dryRun=All", obj)
    if status == 201:
        return "accepted"

    return f"{status} {result.get('reason')}"


def render(name, pin, path):
    subprocess.run(["curl", "--max-time", "60", "-fsSL", "--proto", "=https",
                    pin["url"], "-o", path], check=True)
    if hashlib.sha256(path.read_bytes()).hexdigest() != pin["sha256"]:
        raise ValueError("chart checksum mismatch")
    args = ["./helm3", "template", "probe", path, "--include-crds", "--kube-version", "1.38.0"]
    if name == "loki":
        args += ["--set", "loki.useTestSchema=true,deploymentMode=SingleBinary,singleBinary.replicas=1,"
                 "backend.replicas=0,read.replicas=0,write.replicas=0,loki.storage.type=filesystem"]
    if name == "velero":
        args += ["--set", "backupsEnabled=false,snapshotsEnabled=false"]
    return yaml.load_all(subprocess.check_output(args, timeout=90), Loader=yaml.CSafeLoader)


def seed_calico(pair):
    manifest = subprocess.check_output([
        "curl", "--max-time", "60", "-fsSL", "--proto", "=https",
        "https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests/operator-crds.yaml"])
    if hashlib.sha256(manifest).hexdigest() != "bf24f4d32cbbfe2f8c418e88bcbe5699917c5aaa2e91161747a186e0731a74ba":
        raise ValueError("Calico CRD checksum mismatch")
    for obj in yaml.load_all(manifest, Loader=yaml.CSafeLoader):
        if obj and obj["spec"]["names"]["kind"] in {"APIServer", "Goldmane", "Installation", "Whisker"}:
            for client in pair:
                status, _ = client.call("POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", obj)
                if status != 201:
                    raise RuntimeError((obj["metadata"]["name"], status))


def main():
    pair = [compare.Client(Path(sys.argv[1]), port) for port in (26443, 26444)]
    # Standalone kube-apiserver runs without a ServiceAccount controller.
    for client in pair:
        for namespace in ("default", "kube-system"):
            status, _ = client.call("POST", f"/api/v1/namespaces/{namespace}/serviceaccounts",
                                    {"metadata": {"name": "default"}})
            if status not in (201, 409):
                raise RuntimeError(("serviceaccount", namespace, status))
    seed_calico(pair)
    reports = {}
    for name, pin in json.loads((base / "charts.json").read_text()).items():
        report = reports[name] = {"accepted": 0, "other": [], "gaps": []}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                objects = list(render(name, pin, Path(tmp) / "chart.tgz"))
                # Dry-run each prerequisite before creating it on both disposable
                # servers so dependents see the same namespace and service account.
                order = {"Namespace": 0, "ServiceAccount": 1}
                for obj in sorted(filter(None, objects), key=lambda o: order.get(o["kind"], 2)):
                    statuses = [submit(client, obj) for client in pair]
                    if statuses == ["accepted", "accepted"]:
                        report["accepted"] += 1
                        if obj["kind"] in order:
                            path = "/api/v1/namespaces"
                            if obj["kind"] == "ServiceAccount":
                                path += "/" + obj["metadata"].get("namespace", "default") + "/serviceaccounts"
                            for client in pair:
                                code, _ = client.call("POST", path, obj)
                                if code != 201:
                                    raise RuntimeError((name, path, code))
                    else:
                        key = "other" if statuses[0] == statuses[1] else "gaps"
                        report[key].append([obj["kind"], obj["metadata"].get("name"), *statuses])
        except (subprocess.SubprocessError, ValueError, yaml.YAMLError) as exc:
            report["error"] = type(exc).__name__
        Path(sys.argv[2]).write_text(json.dumps(reports, indent=2))
        print(name, report["accepted"], len(report["other"]), len(report["gaps"]), report.get("error", ""), flush=True)
    return any("error" in r or r["gaps"] or r["other"] or not r["accepted"] for r in reports.values())


if __name__ == "__main__":
    raise SystemExit(main())
