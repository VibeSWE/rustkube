#!/usr/bin/env python3
"""Plan separate two-node coverage for skipped v1.38 storage scenarios.

Supply the skip backlog CSV (test, category) and --list-tests output for
each testdriver. The original names stay in original.txt for an exact rerun.
Only matching upstream scenarios are linked, never substituted as passes.
"""
import argparse
import csv
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan  # noqa: E402


def target(name, category, *, shared_block=False):
    """Return a fixture and exact spec name, or None if no supported match."""
    if category in {"upstream-disabled", "api-version-unavailable"}:
        return None
    if name.startswith("[sig-storage] PersistentVolumes-local [LocalVolumeType: block] Set fsGroup "):
        return "local-csi", name.replace("[LocalVolumeType: block]", "[LocalVolumeType: dir]", 1)
    match = re.search(r"\[Testpattern: ([^]]+)\] (.+)", name)
    if not match:
        return None
    pattern, scenario = match.groups()
    # Serial is a scheduling tag on some in-tree drivers. Keep all feature tags.
    scenario = scenario.replace(" [Serial]", "")
    fixture = "nfs-csi"
    pattern_out = "Dynamic PV (default fs)"
    if scenario.startswith("multiVolume "):
        if "different volume mode" in scenario:
            if "different node" in scenario:
                if not shared_block:
                    return None
                fixture = "network-block"
            else:
                fixture = "local-csi-block"
            pattern_out = "Dynamic PV (block volmode)"
        else:
            pattern_out = "Dynamic PV (filesystem volmode)"
    elif scenario.startswith("ephemeral "):
        if "multiple inline" in scenario:
            fixture = "local-csi"
            pattern_out = "Generic Ephemeral-volume (default fs) (late-binding)"
        else:
            pattern_out = "Generic Ephemeral-volume (default fs) (immediate-binding)"
    elif scenario.startswith("snapshottable "):
        fixture = "local-csi-block"
        policy = re.search(r"\((delete|retain) policy\)$", pattern)
        if not policy:
            return None
        kind = "Ephemeral" if scenario.endswith("(ephemeral)") else "Dynamic"
        pattern_out = f"{kind} Snapshot {policy.group()}"
    elif "correct filesystem size" in scenario:
        fixture = "local-csi-block"
    elif scenario.startswith("provisioning should provision storage with any volume data source"):
        scenario += " [Serial]"
    elif not scenario.startswith(("provisioning ", "subPath ")):
        return None
    driver = {"nfs-csi": "nfs.csi.k8s.io", "network-block": "netpool.rustkube.io"}.get(
        fixture, "local.csi.rustkube.io")
    return fixture, f"{plan.external_prefix(driver)}[Testpattern: {pattern_out}] {scenario}"


def build(rows, catalogs):
    links = {}
    groups = {"original": set()}
    for row in rows:
        name = row["test"]
        if name in links or name not in catalogs["local-csi-block"]:
            raise ValueError(f"duplicate or unlisted original: {name}")
        groups["original"].add(name)
        candidate = target(name, row["category"], shared_block="network-block" in catalogs)
        links[name] = None
        if candidate:
            fixture, alternative = candidate
            if alternative != name and alternative in catalogs[fixture]:
                groups.setdefault(fixture, set()).add(alternative)
                links[name] = alternative
    if not links:
        raise ValueError("empty backlog")
    return links, groups


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backlog", type=Path)
    parser.add_argument("lists", type=Path, help="directory with <fixture>.list for each testdriver")
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    catalogs = {key: set(plan.read_names(args.lists / (key + ".list")))
                for key in ("local-csi", "local-csi-block", "nfs-csi")}
    network = args.lists / "network-block.list"
    if network.is_file():
        catalogs["network-block"] = set(plan.read_names(network))
    with args.backlog.open(newline="", encoding="utf-8") as f:
        links, groups = build(csv.DictReader(f), catalogs)
    args.out.mkdir(parents=True)
    (args.out / "links.json").write_text(json.dumps(links, indent=2, sort_keys=True) + "\n")
    for key, cases in groups.items():
        names = sorted(cases)
        (args.out / (key + ".txt")).write_text("\n".join(names) + "\n")
        (args.out / (key + ".focus")).write_text(plan.ext.focus_regex(names))
        print(key, len(names))


if __name__ == "__main__":
    main()
