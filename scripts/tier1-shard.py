#!/usr/bin/env python3
"""Deterministic package shards for the Tier-1 workspace test job.

Usage:
  scripts/tier1-shard.py --metadata <cargo-metadata.json> --shard I --shards N
                         [--exclude PKG ...] [--split-server-single]

`cargo metadata --no-deps --format-version 1` output is expected. Prints the
package names of shard I (0-based) on one line. Heavy packages are weighted by
measured CI test-CPU seconds (falling back to scaled Rust source bytes for
unmeasured crates) and assigned heaviest-first to the currently lightest shard
(LPT), so the split is balanced, complete, disjoint and reproducible.

With `--split-server-single` and `--shards >= 4`, `rustkube-server-single`
(~45% of total workspace test CPU time) is partitioned into two complementary
half-tokens (`rustkube-server-single:include` on shard 0 and
`rustkube-server-single:exclude` on shard 1) that `scripts/ci-tier1.sh` runs
via De Morgan's Law (`--filter` vs `-- --skip`), guaranteeing exhaustive,
disjoint coverage while cutting critical-path test runtime in half.
"""
import argparse
import json
import os

# Measured aggregate test-CPU seconds from CI logs (4-vCPU ubuntu-latest).
# Unlisted crates fall back to scaled Rust source bytes (~1-15s proxy).
MEASURED_TEST_CPU_SECS = {
    "rustkube-server-single": 1433,
    "rk-apiserver": 274,
    "rk-controller-manager": 262,
    "rk-shadow-mirror": 206,
    "rustkube": 176,
    "rk-kubelet": 145,
    "rk-volume-manager": 118,
    "rk-proxy-ebpf": 81,
    "rk-raft-store": 77,
    "rk-wal": 71,
    "rk-stream": 67,
    "xtask": 51,
    "rk-dst": 46,
    "rustkube-server-managed-rt": 33,
    "rk-kubelet-streaming": 26,
    "rk-proxy": 24,
    "rk-netpol-nft": 16,
    "rustkube-rt": 14,
    "rk-metrics-api": 13,
    "rk-proxy-nft": 13,
    "rk-scheduler": 11,
    "rk-api-meta": 7,
    "rk-informer": 7,
    "rk-raft-store-snapshot": 7,
    "rustkube-oci": 7,
    "rk-client-remote": 6,
    "rk-crypto-kms": 6,
    "rk-csi-node": 5,
    "rk-cel": 4,
    "rk-ssa": 4,
    "rk-admission": 4,
}

# Exact split of rustkube-server-single into two balanced halves (~703s vs ~730s):
# ci-tier1.sh matches `:include` with `--filter` and `:exclude` with `-- --skip`.
SERVER_SINGLE_PKG = "rustkube-server-single"
SERVER_SINGLE_INCLUDE_WEIGHT = 703
SERVER_SINGLE_EXCLUDE_WEIGHT = 730


def package_weight(name, root):
    """Estimated test cost in CPU-seconds (measured cost or source-byte proxy)."""
    if name in MEASURED_TEST_CPU_SECS:
        return MEASURED_TEST_CPU_SECS[name]
    source_bytes = 0
    for sub in ("src", "tests", "benches", "examples"):
        for dirpath, _dirs, files in os.walk(os.path.join(root, sub)):
            for fname in files:
                if fname.endswith(".rs"):
                    source_bytes += os.path.getsize(os.path.join(dirpath, fname))
    build_rs = os.path.join(root, "build.rs")
    if os.path.isfile(build_rs):
        source_bytes += os.path.getsize(build_rs)
    return max(1, (source_bytes + 99_999) // 100_000)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--metadata", required=True, help="cargo metadata --no-deps JSON")
    ap.add_argument("--shard", type=int, required=True)
    ap.add_argument("--shards", type=int, required=True)
    ap.add_argument("--exclude", nargs="*", default=[], metavar="PKG")
    ap.add_argument(
        "--split-server-single",
        action="store_true",
        help="Split rustkube-server-single into :include/:exclude tokens when shards >= 4",
    )
    a = ap.parse_args(argv)
    if a.shards < 1 or not 0 <= a.shard < a.shards:
        ap.error(f"--shard must be in 0..{a.shards}")
    with open(a.metadata, encoding="utf-8") as f:
        meta = json.load(f)
    excluded = set(a.exclude)
    weighted = []
    split_server = False
    for pkg in meta["packages"]:
        name = pkg["name"]
        if name in excluded:
            continue
        if a.split_server_single and a.shards >= 4 and name == SERVER_SINGLE_PKG:
            split_server = True
            continue
        root = os.path.dirname(pkg["manifest_path"])
        weighted.append((package_weight(name, root), name))
    loads = [0] * a.shards
    shards = [[] for _ in range(a.shards)]
    if split_server:
        # Pin the two complementary halves onto shards 0 and 1 before LPT fills the rest.
        loads[0] += SERVER_SINGLE_INCLUDE_WEIGHT
        shards[0].append(f"{SERVER_SINGLE_PKG}:include")
        loads[1] += SERVER_SINGLE_EXCLUDE_WEIGHT
        shards[1].append(f"{SERVER_SINGLE_PKG}:exclude")
    for weight, name in sorted(weighted, key=lambda w: (-w[0], w[1])):
        i = min(range(a.shards), key=lambda j: (loads[j], j))
        loads[i] += weight
        shards[i].append(name)
    print(" ".join(sorted(shards[a.shard])))


if __name__ == "__main__":
    main()
