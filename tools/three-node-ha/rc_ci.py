#!/usr/bin/env python3
"""Stage private dispatch manifests and validate the HA result on each runner.

Read event JSON as data. Only validated commit IDs and compiler versions are passed
to the build shell. Each test job gets its own empty result ledger.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "release-candidate"))
import rc

GATES = {
    "three-node-ha": "three-node-ha",
    "leader-kills": "three-node-ha-leader-kills",
    "rolling-upgrade": "three-node-ha-rolling-upgrade",
}


def read_pair(inputs: dict) -> dict:
    pair = {}
    for side, key in (("candidate", "rc_manifest"), ("previous", "previous_rc_manifest")):
        if not inputs.get(key):
            raise ValueError(f"rc-qualification requires {key}")
        m = rc.validate_manifest(json.loads(inputs[key]))
        if m["branch"] != rc.DEFAULT_BRANCH or not rc.COMMIT_RE.fullmatch(m["commit"]):
            raise ValueError(f"{key} must pin a commit on {rc.DEFAULT_BRANCH}")
        if not rc.RC_ID_RE.fullmatch(m["rc_id"]) or m["results_file"] != "results.jsonl":
            raise ValueError(f"{key} requires a valid RC id and a local results.jsonl")
        if (set(m["binaries"]) != {name for name, _, _ in rc.SHIPPED_BINARIES}
                or set(m.get("multicall_aliases") or []) != set(rc.MULTICALL_ALIASES)):
            raise ValueError(f"{key} must pin both release binaries and declare the multicall aliases")
        pair[side] = m

    old, new = pair["previous"], pair["candidate"]
    if (old["rc_id"] == new["rc_id"] or old["commit"] == new["commit"]
            or old["binaries"]["rustkube"]["sha256"] == new["binaries"]["rustkube"]["sha256"]):
        raise ValueError("the upgrade needs distinct RC ids, commits and rustkube binaries")
    return pair


def toolchain(inputs: dict, side: str) -> tuple[str, str]:
    def version(key: str) -> str:
        override = inputs.get("previous_" + key) if side == "previous" else None
        return override or inputs.get(key, "")

    rustc, gcc = version("rc_rustc"), version("rc_gcc")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", rustc):
        raise ValueError("set a pinned Rust version (X.Y.Z)")
    if not re.fullmatch(r"13\.[0-9]+\.[0-9]+-[0-9a-z.+~]+", gcc):
        raise ValueError("set a pinned Ubuntu GCC 13 package revision")
    return rustc, gcc


def check_history(pair: dict, repo: Path) -> None:
    old, new = pair["previous"]["commit"], pair["candidate"]["commit"]
    for ancestor, tip in ((old, new), (new, f"refs/remotes/origin/{rc.DEFAULT_BRANCH}")):
        if subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", ancestor, tip]).returncode:
            raise ValueError(f"{ancestor} is not an ancestor of {tip}")
    for m in pair.values():
        profile = rc.parse_cargo_release_profile(rc.git_show_file(repo, m["commit"], "Cargo.toml"))
        if profile != m["cargo_profile"]:
            raise ValueError(f"{m['rc_id']} release profile differs from the pinned commit")


def check_result(path: Path, suite: str) -> None:
    """A successful process alone cannot qualify the wrong RC, gate or binary."""
    _, _, entries, rejected = rc.read_results(path)
    if rejected or len(entries) != 1:
        raise ValueError(f"expected one result bound to the candidate manifest, got {len(entries)} valid and {len(rejected)} rejected")
    entry = entries[0]
    if (entry.get("gate") != GATES[suite] or not rc.entry_counts(entry)
            or "rustkube-server-single" not in entry["verified_binaries"]):
        raise ValueError(f"missing a qualifying PASS for {GATES[suite]}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--build", choices=("branch", "previous", "candidate"))
    mode.add_argument("--check-result", choices=GATES)
    args = parser.parse_args()
    root = Path(os.environ["RUNNER_TEMP"]) / "ha-rc"
    candidate = root / "candidate" / "manifest.json"
    if args.check_result:
        check_result(candidate, args.check_result)
        return

    inputs = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text()).get("inputs") or {}
    if args.build == "branch":
        if inputs.get("rc_manifest") or inputs.get("previous_rc_manifest"):
            raise ValueError("select rc-qualification to run with manifests")
        return

    pair = read_pair(inputs)
    if args.build:
        check_history(pair, ROOT)
        rustc, gcc = toolchain(inputs, args.build)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
            print(f"commit={pair[args.build]['commit']}", file=output)
            print(f"rustc={rustc}", file=output)
            print(f"gcc={gcc}", file=output)

    for side, manifest in pair.items():
        path = root / side / "manifest.json"
        rc.atomic_write_json(path, manifest)
        print(f"{side} {manifest['rc_id']} commit {manifest['commit']} manifest SHA-256 {rc.canonical_manifest_sha256(manifest)}")
        # Validate both cuts without requiring other gates to have run yet.
        blockers = rc.rc_status(path)["blockers"]
        if blockers:
            raise ValueError(f"{side}: " + "; ".join(blockers))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, rc.RcError) as exc:
        sys.exit(f"HA qualification failed: {exc}")
