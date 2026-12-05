#!/usr/bin/env python3
"""Records the `upstream` section of `tools/served-surface/surface.json`.

The served-surface gate compares what `rustkube-server-single` serves with what
a stock `kube-apiserver` of the pinned release serves by default. This script
captures the upstream side ONCE from a live stock control plane; CI never needs
an upstream binary afterwards.

It boots the pinned `etcd` + `kube-apiserver`
(`tools/kubectl-skew-harness/versions.json`, checksum-verified) through the
skew harness' sandbox-only `control-plane up --no-controllers`, reads the
legacy discovery documents (`/version`, `/api`, `/api/v1`, `/apis` and every
`/apis/<group>/<version>`) with the pinned `kubectl get --raw`, and rewrites
only the `upstream` object of the fixture. The hand-maintained `owners`,
`reopen` and `notes` objects are preserved byte-for-byte in meaning, and the
run fails when a recorded resource has no owner rule.

    SKEW_HARNESS_SANDBOX=1 python3 tools/served-surface/record_upstream.py

Options:
    --kubeconfig PATH   record from an already running stock control plane
                        instead of starting one
    --check             do not write: fail unless the committed `upstream`
                        equals what the live control plane serves
    --out PATH          fixture path (default: tools/served-surface/surface.json)

The output is deterministic (sorted resources, sorted verbs, 2-space JSON), so
recording twice from the same release is a no-op.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
FIXTURE = Path(__file__).resolve().parent / "surface.json"

sys.path.insert(0, str(SKEW_DIR))
from skewharness import controlplane, install  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import surface  # noqa: E402


def raw(kubectl: Path, kubeconfig: Path, path: str) -> dict:
    out = subprocess.run(
        [str(kubectl), f"--kubeconfig={kubeconfig}", "get", "--raw", path],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    ).stdout
    return json.loads(out)


def record(kubectl: Path, kubeconfig: Path) -> dict:
    """The normalized upstream surface of the control plane behind `kubeconfig`."""
    version = raw(kubectl, kubeconfig, "/version")["gitVersion"]
    core = raw(kubectl, kubeconfig, "/api")["versions"]
    group_list = raw(kubectl, kubeconfig, "/apis")["groups"]
    docs: dict[str, dict] = {v: raw(kubectl, kubeconfig, f"/api/{v}") for v in core}
    groups = []
    for g in group_list:
        versions = [v["version"] for v in g["versions"]]
        groups.append(
            {
                "name": g["name"],
                "versions": versions,
                "preferredVersion": g["preferredVersion"]["version"],
            }
        )
        for v in versions:
            docs[f"{g['name']}/{v}"] = raw(kubectl, kubeconfig, f"/apis/{g['name']}/{v}")
    return surface.normalize_discovery(version, core, groups, docs)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kubeconfig", type=Path)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--out", type=Path, default=FIXTURE)
    args = ap.parse_args()

    cache = install.default_cache_dir()
    kubectl = install.resolve(cache, "kubectl", "1.37")
    started: Path | None = None
    try:
        if args.kubeconfig is None:
            if os.environ.get("SKEW_HARNESS_SANDBOX") != "1":
                raise SystemExit("refusing to start a stock control plane outside a throwaway sandbox (set SKEW_HARNESS_SANDBOX=1)")
            started = Path(tempfile.mkdtemp(prefix="served-surface-stock-"))
            kubeconfig = controlplane.up(started, cache, controllers=False)
        else:
            kubeconfig = args.kubeconfig
        upstream = record(kubectl, kubeconfig)
    finally:
        if started is not None:
            controlplane.rollback_started(started)
            controlplane.down(started)

    pinned = install.load_versions()["control_plane"]["kube-apiserver"]
    if upstream["kubernetesVersion"] != pinned["version"]:
        raise SystemExit(f"recorded {upstream['kubernetesVersion']} but versions.json pins {pinned['version']}")
    upstream["recordedFrom"] = {
        "binary": "kube-apiserver",
        "version": pinned["version"],
        "sha256": pinned["artifacts"]["linux/amd64"]["sha256"],
        "how": "SKEW_HARNESS_SANDBOX=1 python3 tools/served-surface/record_upstream.py "
        "(skew harness `control-plane up --no-controllers`: default feature gates and API enablement)",
    }

    fixture = json.loads(args.out.read_text()) if args.out.exists() else {}
    if args.check:
        if fixture.get("upstream") != upstream:
            raise SystemExit(f"{args.out}: `upstream` differs from the live stock control plane; re-record it")
        print(f"{args.out}: upstream section matches {upstream['kubernetesVersion']}")
        return 0
    fixture["upstream"] = upstream
    fixture.setdefault("owners", {})
    fixture.setdefault("reopen", {})
    unowned = [key for key in surface.resource_keys(upstream) if surface.owner_of(fixture, key) is None]
    args.out.write_text(surface.dump(fixture))
    n = len(list(surface.resource_keys(upstream)))
    print(f"wrote {args.out}: {upstream['kubernetesVersion']}, {len(upstream['resources'])} group-versions, {n} resources and subresources")
    if unowned:
        print("resources without an owner rule (add them to `owners`):", file=sys.stderr)
        for key in unowned:
            print(f"  {key}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
