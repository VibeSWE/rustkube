#!/usr/bin/env python3
"""Missed-mutant ratchet for the weekly cargo-mutants run (.github/workflows/mutants.yml).

The committed baseline (tools/mutants/baseline.json) lists, per crate, how many shards the
weekly run uses and the mutants that survived when the baseline was last recorded. A run
fails only when a crate's missed-mutant count goes UP; fewer survivors print a hint to
lower the baseline with `update`.

  ratchet.py plan   --baseline B [--crates a,b]       matrix JSON: [{"crate","shard","shards"}]
  ratchet.py check  --baseline B --results DIR [--crates a,b]  exit 1 if any crate has more missed mutants
  ratchet.py update --baseline B --results DIR        rewrite B from DIR (counts + survivor names)
  ratchet.py diff-gate --results DIR                  PR --in-diff gate: exit 1 on any survivor

DIR holds one sub-directory per shard, named `<crate>--<shard>` and containing the
`mutants.out` directory that `cargo mutants --output` wrote. Timeouts are reported but never
ratcheted (runner noise); a shard cut short by the time box only lowers its counts, so a
count above the baseline is still a real increase.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter

SCHEMA = 1
LOC = re.compile(r"^(?P<file>[^:]+):\d+:\d+: ")
CRATE_RE = re.compile(r"^rk-[a-z0-9-]+$|^rustkube[a-z0-9-]*$")


def normalize(name: str) -> str:
    """Drops `:line:col` so a survivor keeps its identity when unrelated lines move."""
    return LOC.sub(lambda m: m.group("file") + ": ", name.strip(), count=1)


def load_baseline(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        base = json.load(f)
    if base.get("schema") != SCHEMA:
        raise SystemExit(f"{path}: schema {base.get('schema')!r}, want {SCHEMA}")
    for crate, entry in base["crates"].items():
        if not CRATE_RE.match(crate):
            raise SystemExit(f"{path}: bad crate name {crate!r}")
        shards = entry.get("shards")
        if not isinstance(shards, int) or not 1 <= shards <= 32:
            raise SystemExit(f"{path}: {crate}: shards must be 1..32")
        if entry.get("missed") != len(entry.get("missed_mutants", [])):
            raise SystemExit(f"{path}: {crate}: missed != len(missed_mutants)")
    return base


def plan(base: dict, only: list[str] | None) -> list[dict]:
    out = []
    for crate, entry in sorted(base["crates"].items()):
        if only and crate not in only:
            continue
        for shard in range(entry["shards"]):
            out.append({"crate": crate, "shard": shard, "shards": entry["shards"]})
    return out


def _lines(path: str) -> list[str]:
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [line.rstrip("\n") for line in f if line.strip()]


def collect(results: str) -> dict[str, dict]:
    """Merges every `<crate>--<shard>/mutants.out` under `results` into per-crate totals."""
    crates: dict[str, dict] = {}
    for entry in sorted(os.listdir(results)):
        crate, sep, shard = entry.rpartition("--")
        out = os.path.join(results, entry, "mutants.out")
        if not sep or not shard.isdigit() or not os.path.isdir(out):
            continue
        agg = crates.setdefault(
            crate, {"shards_seen": 0, "complete": True, "caught": 0, "missed": [], "timeout": 0, "unviable": 0}
        )
        agg["shards_seen"] += 1
        agg["caught"] += len(_lines(os.path.join(out, "caught.txt")))
        agg["missed"] += [normalize(n) for n in _lines(os.path.join(out, "missed.txt"))]
        agg["timeout"] += len(_lines(os.path.join(out, "timeout.txt")))
        agg["unviable"] += len(_lines(os.path.join(out, "unviable.txt")))
        if not _complete(out):
            agg["complete"] = False
    return crates


def _complete(out: str) -> bool:
    """A shard is complete when outcomes.json accounts for every mutant it was given."""
    try:
        with open(os.path.join(out, "outcomes.json"), encoding="utf-8") as f:
            o = json.load(f)
    except (OSError, ValueError):
        return False
    total = o.get("total_mutants")
    done = sum(1 for x in o.get("outcomes", []) if x.get("scenario") != "Baseline")
    return isinstance(total, int) and done >= total


def check(base: dict, crates: dict[str, dict], only: list[str] | None = None) -> tuple[int, list[str]]:
    report, worse = [], 0
    report.append(f"{'crate':<26}{'base':>6}{'now':>6}{'caught':>8}{'timeout':>8}  state")
    for crate, entry in sorted(base["crates"].items()):
        if only and crate not in only:
            continue
        got = crates.get(crate)
        if got is None:
            report.append(f"{crate:<26}{entry['missed']:>6}{'-':>6}{'-':>8}{'-':>8}  NO RESULTS")
            worse += 1
            continue
        now = len(got["missed"])
        state = "ok"
        if got["shards_seen"] < entry["shards"]:
            state = f"partial ({got['shards_seen']}/{entry['shards']} shards)"
        elif not got["complete"]:
            state = "partial (time box)"
        if now > entry["missed"]:
            worse += 1
            new = Counter(got["missed"]) - Counter(entry["missed_mutants"])
            state = f"MORE SURVIVORS (+{now - entry['missed']}); new: " + "; ".join(sorted(new.elements())[:20])
        elif now < entry["missed"] and state == "ok":
            state = f"fewer survivors: run `ratchet.py update` to lower the baseline to {now}"
        report.append(f"{crate:<26}{entry['missed']:>6}{now:>6}{got['caught']:>8}{got['timeout']:>8}  {state}")
    return worse, report


def update(base: dict, crates: dict[str, dict]) -> dict:
    new = {"schema": SCHEMA, "cargo_mutants": base.get("cargo_mutants", ""), "crates": {}}
    for crate, entry in sorted(base["crates"].items()):
        got = crates.get(crate)
        if got is None or got["shards_seen"] < entry["shards"] or not got["complete"]:
            new["crates"][crate] = entry  # never record a baseline from a partial run
            continue
        missed = sorted(got["missed"])
        new["crates"][crate] = {
            "shards": entry["shards"],
            "caught": got["caught"],
            "missed": len(missed),
            "timeout": got["timeout"],
            "unviable": got["unviable"],
            "missed_mutants": missed,
        }
    return new


def diff_gate(results: str) -> tuple[int, list[str]]:
    missed: list[str] = []
    for entry in sorted(os.listdir(results)):
        missed += _lines(os.path.join(results, entry, "mutants.out", "missed.txt"))
    return len(missed), [f"MISSED {m}" for m in missed]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["plan", "check", "update", "diff-gate"])
    ap.add_argument("--baseline", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "baseline.json"))
    ap.add_argument("--results")
    ap.add_argument("--crates", default="")
    a = ap.parse_args(argv)
    if a.cmd == "diff-gate":
        n, lines = diff_gate(a.results)
        print("\n".join(lines) or "no surviving mutants in the diff")
        return 1 if n else 0
    base = load_baseline(a.baseline)
    only = [c for c in a.crates.replace(",", " ").split() if c] or None
    if a.cmd == "plan":
        print(json.dumps(plan(base, only)))
        return 0
    if not a.results:
        ap.error("--results is required")
    crates = collect(a.results)
    if a.cmd == "check":
        worse, lines = check(base, crates, only)
        print("\n".join(lines))
        return 1 if worse else 0
    with open(a.baseline, "w", encoding="utf-8") as f:
        json.dump(update(base, crates), f, indent=1, sort_keys=True)
        f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
