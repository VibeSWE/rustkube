#!/usr/bin/env python3
"""Deterministic package shards for the Tier-1 workspace test job.

Usage:
  scripts/tier1-shard.py --metadata <cargo-metadata.json> --shard I --shards N
                         [--exclude PKG ...]

`cargo metadata --no-deps --format-version 1` output is expected. Prints the
package names of shard I (0-based) on one line. Packages are weighted by their
Rust source bytes (a proxy for build/test cost) and assigned heaviest-first to
the currently lightest shard (LPT), so the split is balanced, complete,
disjoint and reproducible.
"""
import argparse
import json
import os


def package_weight(root):
    """Rust bytes under src/, tests/, benches/, examples/ and build.rs."""
    weight = 0
    for sub in ("src", "tests", "benches", "examples"):
        for dirpath, _dirs, files in os.walk(os.path.join(root, sub)):
            for name in files:
                if name.endswith(".rs"):
                    weight += os.path.getsize(os.path.join(dirpath, name))
    build_rs = os.path.join(root, "build.rs")
    if os.path.isfile(build_rs):
        weight += os.path.getsize(build_rs)
    return max(weight, 1)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--metadata", required=True, help="cargo metadata --no-deps JSON")
    ap.add_argument("--shard", type=int, required=True)
    ap.add_argument("--shards", type=int, required=True)
    ap.add_argument("--exclude", nargs="*", default=[], metavar="PKG")
    a = ap.parse_args(argv)
    if a.shards < 1 or not 0 <= a.shard < a.shards:
        ap.error(f"--shard must be in 0..{a.shards}")
    with open(a.metadata, encoding="utf-8") as f:
        meta = json.load(f)
    excluded = set(a.exclude)
    weighted = []
    for pkg in meta["packages"]:
        name = pkg["name"]
        if name in excluded:
            continue
        root = os.path.dirname(pkg["manifest_path"])
        weighted.append((package_weight(root), name))
    loads = [0] * a.shards
    shards = [[] for _ in range(a.shards)]
    for weight, name in sorted(weighted, key=lambda w: (-w[0], w[1])):
        i = min(range(a.shards), key=lambda j: (loads[j], j))
        loads[i] += weight
        shards[i].append(name)
    print(" ".join(sorted(shards[a.shard])))


if __name__ == "__main__":
    main()
