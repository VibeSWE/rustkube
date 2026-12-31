#!/usr/bin/env python3
"""Render pinned charts offline or exercise one release per fresh disposable guest.

The live path installs cluster-scoped resources including CRDs. Discard the
guest after each chart. Never use a shared cluster. Reports omit Helm output
because templates and errors can contain generated secrets.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import urllib.request

CATALOG = json.loads(Path(__file__).with_name("charts.json").read_text())


def archive(name, cache, fetch):
    entry = CATALOG[name]
    path = cache / (name + ".tgz")
    if fetch and not path.exists():
        request = urllib.request.Request(entry["url"], headers={"User-Agent": "RustKube-chart-compat/1.0"})
        with urllib.request.urlopen(request, timeout=90) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise ValueError("download checksum mismatch")
        path.write_bytes(data)
    if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
        raise ValueError("cached checksum mismatch")
    return str(path.resolve())


def exercise(name, args, invoke):
    steps = []
    result = dict(chart=name, version=CATALOG[name]["version"], steps=steps,
                  mode="lifecycle" if args.kubeconfig else "render", passed=False)
    stage = "checksum"
    try:
        path = archive(name, args.cache, args.fetch)
        release = "rk-" + secrets.token_hex(5)
        values = []
        if "values" in CATALOG[name]:
            for key, value in CATALOG[name]["values"].items():
                values.extend(["--set-json", f"{key}={json.dumps(value)}"])
        if args.values:
            values.extend(["-f", str(args.values)])
        stage = "render"
        rendered = invoke("template", release, path, "--kube-version", "1.38.0",
                          "--include-crds", "--namespace", release, *values)
        if not any(line.startswith(b"kind: ") for line in rendered.splitlines()):
            raise ValueError("no resources")
        steps.append(stage)
        if args.kubeconfig:
            opts = ["--kubeconfig", str(args.kubeconfig.resolve()), "--namespace", release]
            wait = ["--wait", "--wait-for-jobs", "--timeout", "5m"]
            upgrade = ["-f", str(args.upgrade_values)] if args.upgrade_values else []
            original = None
            stage = "install"
            try:
                for revision, (stage, cmd) in enumerate([
                    ("install", ["install", release, path, "--create-namespace", *values]),
                    ("upgrade", ["upgrade", release, path, "--description", "upgrade probe", *values, *upgrade]),
                    ("rollback", ["rollback", release, "1"]),
                ], 1):
                    invoke(*cmd, *opts, *wait)
                    status = json.loads(invoke("status", release, *opts, "-o", "json"))
                    if (status["version"], status["info"]["status"]) != (revision, "deployed"):
                        raise ValueError("unexpected release state")
                    manifest = invoke("get", "manifest", release, *opts)
                    if not manifest.strip():
                        raise ValueError("empty manifest")
                    if revision == 1:
                        original = manifest
                    elif revision == 2 and upgrade and manifest == original:
                        raise ValueError("upgrade values did not change any resources")
                    elif revision == 3 and manifest != original:
                        raise ValueError("rollback did not restore the first manifest")
                    steps.append(stage)
            finally:
                previous = stage
                stage = "uninstall"
                invoke("uninstall", release, *opts, "--wait", "--ignore-not-found")
                if json.loads(invoke("list", "--all", *opts, "-o", "json")) != []:
                    raise ValueError("release still present")
                steps.append("uninstall")
                stage = previous
        result["passed"] = True
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        result.update(failed_step=stage, error=type(exc).__name__)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cache", type=Path, required=True)
    p.add_argument("--helm", default="helm")
    p.add_argument("--fetch", action="store_true")
    p.add_argument("--chart", choices=sorted(CATALOG))
    p.add_argument("--values", type=Path)
    p.add_argument("--upgrade-values", type=Path,
                   help="extra live upgrade values, must change the rendered manifest")
    p.add_argument("--kubeconfig", type=Path)
    args = p.parse_args()
    if args.kubeconfig and (not args.chart or os.getenv("DISPOSABLE_RK_VM") != "1"
                            or not args.kubeconfig.is_file()):
        p.error("live runs require DISPOSABLE_RK_VM=1, one --chart and a guest kubeconfig")
    if args.upgrade_values and not args.kubeconfig:
        p.error("--upgrade-values requires live mode")
    if args.values and not args.chart:
        p.error("--values applies to a single --chart")
    args.cache.mkdir(parents=True, exist_ok=True)

    def invoke(*cmd):
        return subprocess.run([args.helm, *cmd], capture_output=True, check=True, timeout=660).stdout

    results = [exercise(name, args, invoke) for name in ([args.chart] if args.chart else CATALOG)]
    print(json.dumps(results, indent=2))
    return int(any(not r["passed"] for r in results))


if __name__ == "__main__":
    sys.exit(main())
