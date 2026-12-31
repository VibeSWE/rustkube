#!/usr/bin/env python3
"""Materialize both v1.38 testdrivers once, for the dry run and both disposable venues."""
import argparse
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROFILES = ("filesystem", "snapshot", "block", "modify", "performance")


def reference(local):
    # These are the only venue-specific fields in the checked-in testdriver templates.
    return (local.replace("topology.local.csi.rustkube.io/node", "topology.hostpath.csi/node")
            .replace("Name: local.csi.rustkube.io", "Name: hostpath.csi.k8s.io")
            .replace("FromExistingClassName: local-csi-", "FromExistingClassName: csi-hostpath-")
            .replace("FromExistingClassName: local-csi\n", "FromExistingClassName: csi-hostpath-wffc\n"))


def template(name):
    text = (HERE / (name + ".testdriver.yaml")).read_text()
    return "".join(line + "\n" for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))


def pair(profile):
    if profile not in PROFILES:
        raise ValueError("unknown storage profile")
    local = template("local-csi" if profile == "filesystem" else "local-csi-" + profile)
    upstream = template("hostpath-baseline") if profile == "filesystem" else reference(local)
    if reference(local) != upstream:
        raise ValueError("testdriver capability or fixture mismatch")
    return local, upstream


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    local, upstream = pair(args.profile)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "local.yaml").write_text(local)
    (args.out / "hostpath.yaml").write_text(upstream)
    (args.out / "profile").write_text(args.profile + "\n")
